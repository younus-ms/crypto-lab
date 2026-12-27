LAB.define({
  id: 'ecdsa-reuse', num: 43, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h10a4 4 0 010 8H8"/><path d="M8 4L4 8l4 4"/></svg>',
  title: { ar: 'nonce اتكرر مرة واحدة: المفتاح الخاص بيسقط', en: 'One repeated nonce and the private key falls out' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'توقيعان بنفس الـnonce بيدّوا معادلتين بمجهولين — والحل بيطلّع المفتاح الخاص.', en: 'Two signatures under one nonce give two equations in two unknowns, and the solution is the private key.' },
  fact: {
    ar: 'في ECDSA: s = k⁻¹(e + r·d). لو نفس k اتستخدم لتوقيع رسالتين، عندنا: s₁ − s₂ = k⁻¹(e₁ − e₂)، فنقدر نطلّع k = (e₁ − e₂)/(s₁ − s₂) mod n، وبعدها d = (s₁·k − e₁)/r mod n. مفيش تخمين ولا قوة حسابية — جبر بس. ده حصل فعليًا: سوني بلايستيشن 3 (2010) اتكسر كده، وبيتكوين شافت محافظ اتسرقت بسبب مولّدات عشوائية ضعيفة. الحل: nonce حتمي من المفتاح والرسالة (RFC 6979) أو عشوائي موثوق مضمون التفرد.',
    en: 'In ECDSA, s = k⁻¹(e + r·d). If the same k signs two messages, then s₁ − s₂ = k⁻¹(e₁ − e₂), so k = (e₁ − e₂)/(s₁ − s₂) mod n, and then d = (s₁·k − e₁)/r mod n. No guessing and no brute force, just algebra. It has happened in the field: the PlayStation 3 in 2010 fell this way, and Bitcoin wallets have been drained by weak random generators. The fix is a deterministic nonce derived from key and message (RFC 6979), or a trustworthy generator with a guarantee of uniqueness.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «وقّع بنفس الـnonce» وشوف k وd بيطلعوا من التوقيعين. غيّر الرسالتين — نفس النتيجة، طول ما الـk واحد.',
    en: '<b>Try this:</b> press “sign with the same nonce” and watch k and d come out of the two signatures. Change the messages: same outcome as long as k is shared.'
  },
  schematic: false,
  source: { label: 'FIPS 186-5 §6.4.1; RFC 6979 §3.2 (why k must be unique)', url: 'https://www.rfc-editor.org/rfc/rfc6979' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var kp = CR.ecKeypair();
    var n = CR.P256.n;
    var m1 = 'send 10 to alice', m2 = 'send 900 to mallory';

    var mK = api.metric({ label: { ar: 'الـnonce المستخرج', en: 'Recovered nonce' } });
    var mD = api.metric({ label: { ar: 'المفتاح الخاص', en: 'Private key' } });
    var mMatch = api.metric({ label: { ar: 'مطابق للمفتاح الحقيقي؟', en: 'Matches the real key?' } });

    // توقيع بـnonce معيّنة — الحالة اللي بتحصل لما المولّد العشوائي يعيد نفس القيمة
    function signWith(msg, k) {
      var e = CR.bytesToBig(CR.sha256(CR.utf8(msg))) % n;
      var R = CR.ecMul(k, CR.ecG());
      var r = R.x % n;
      var s = (CR.modInv(k, n) * (e + r * kp.d)) % n;
      if (s < 0n) s += n;
      return { r: r, s: s, e: e };
    }
    api.ui.text(api.panel, { label: { ar: 'الرسالة الأولى', en: 'First message' }, value: m1, maxLength: 28, oninput: function (v) { m1 = v; draw(); } });
    api.ui.text(api.panel, { label: { ar: 'الرسالة التانية', en: 'Second message' }, value: m2, maxLength: 28, oninput: function (v) { m2 = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع الرسالتين بنفس الـnonce', en: 'Sign both with one nonce' }, onclick: function () { draw(); } });
    CU.note(api.panel, api.t(
      '<b>الإصلاح:</b> nonce حتمي (RFC 6979) — نفس المفتاح والرسالة بيدّوا نفس الـk دايمًا، ورسالتين مختلفتين بيدّوا k مختلف. ده اللي بيستخدمه البيتكوين والمحافظ الحديثة.',
      '<b>The fix:</b> a deterministic nonce (RFC 6979): the same key and message always give the same k, and two different messages give different ones. That is what Bitcoin and modern wallets use.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var k = CR.bytesToBig(CR.rand(32)) % (n - 1n) + 1n;
      var s1 = signWith(m1, k), s2 = signWith(m2, k);

      // الاستخراج: k = (e1−e2)/(s1−s2)، d = (s1·k − e1)/r
      var eDiff = ((s1.e - s2.e) % n + n) % n;
      var sDiff = ((s1.s - s2.s) % n + n) % n;
      var kRec = (eDiff * CR.modInv(sDiff, n)) % n;
      var dRec = (((s1.s * kRec - s1.e) % n) * CR.modInv(s1.r, n)) % n;
      if (dRec < 0n) dRec += n;

      var x0 = 26, y = 34;
      function hx(v) { return v.toString(16).slice(0, 24) + '…'; }
      function line(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 175, y, color, { size: 10, mono: true });
        y += 22;
      }
      line(api.t('توقيع ١ (r₁, s₁)', 'signature 1 (r₁, s₁)'), hx(s1.r) + ', ' + hx(s1.s), '#37d6c2');
      line(api.t('توقيع ٢ (r₂, s₂)', 'signature 2 (r₂, s₂)'), hx(s2.r) + ', ' + hx(s2.s), '#37d6c2');
      CU.label(ctx, api.t('نفس r في التوقيعين = نفس الـnonce', 'the same r in both = the same nonce'), x0 + 175, y - 4, s1.r === s2.r ? '#f7b23f' : '#6b7f99', { size: 9.5 });
      y += 8;

      CU.label(ctx, api.t('الجبر', 'the algebra'), x0, y, '#f7b23f', { size: 10.5 });
      y += 18;
      line('k = (e₁ − e₂) / (s₁ − s₂) mod n', hx(kRec), '#ef6472');
      line('d = (s₁·k − e₁) / r mod n', hx(dRec), '#ef6472');

      var match = dRec === kp.d;
      CU.box(ctx, x0, y + 6, Math.min(430, w - 60), 30, (match ? '#ef6472' : '#6b7f99') + '18', (match ? '#ef6472' : '#6b7f99') + '55', 7);
      CU.label(ctx, match
        ? api.t('المفتاح الخاص الحقيقي اتكشف من توقيعين — ومحدش كسر أي تشفير', 'the real private key came out of two signatures, with no cipher broken')
        : api.t('ما طابقش — جرّب تاني', 'did not match, try again'),
        x0 + 14, y + 26, match ? '#ef6472' : '#93a6c0', { size: 10.5 });

      mK.set('\u202A' + kRec.toString(16).slice(0, 10) + '…\u202C');
      mD.set('\u202A' + dRec.toString(16).slice(0, 10) + '…\u202C');
      mD.tone('#ef6472');
      mMatch.set(match ? api.t('مطابق', 'match') : api.t('لا', 'no'));
      mMatch.tone(match ? '#ef6472' : '#6b7f99');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> في التوقيع الرقمي، العشوائية مش تفصيلة — هي اللي بتحمي المفتاح. nonce حتمي واحد بيقفل الباب ده نهائيًا.',
      '<b>Takeaway:</b> in a digital signature randomness is not a detail: it is what protects the key. One deterministic nonce closes that door for good.'));
    api.anim(function () { draw(); });
    draw();
  }
});
