LAB.define({
  id: 'blind', num: 85, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12s4-7 9-7 9 7 9 7-4 7-9 7-9-7-9-7z"/><path d="M4 4l16 16"/></svg>',
  title: { ar: 'التوقيع الأعمى: البنك يوقّع ولا يعرف على إيه', en: 'Blind signature: the bank signs without seeing what' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'بتضرب الرسالة في عامل عشوائي، البنك يوقّع المزيج، وبعدين تشيل العامل. التوقيع سليم، والبنك مش قادر يربطه بالرسالة.', en: 'Multiply the message by a random factor, let the bank sign the blend, then remove the factor. The signature is valid and the bank cannot link it back.' },
  fact: {
    ar: 'التوقيع الأعمى (شوم ١٩٨٢) بيخلي الموقّع يوقّع رسالة من غير ما يشوفها: العميل بيختار r عشوائي coprime مع n، ويحسب m′ = m·r^e mod n، والبنك يوقّع m′^d = s′، والعميل يشيل العامل: s = s′·r⁻¹ mod n. الناتج توقيع صحيح على m، والبنك شاف m′ بس ومش قادر يربطه بـm — دي خاصية «عدم القابلية للربط» اللي بتقوم عليها النقود الرقمية والتصويت الإلكتروني وe-cash. المحطة دي بتنفّذها بـRSA حقيقي (512 بت — تصغير معلن) وبدون حشو FDH (تبسيط معلن في المحطة وفي SOURCES.md؛ التنفيذ الحقيقي بيستخدم RSA-FDH أو توقيعًا أعمى على منحنى).',
    en: 'A blind signature (Chaum, 1982) lets a signer sign a message it never sees: the client picks a random r coprime with n, computes m′ = m·r^e mod n, the bank signs m′^d = s′, and the client removes the factor: s = s′·r⁻¹ mod n. The result is a valid signature on m, while the bank saw only m′ and cannot link it to m — the unlinkability property behind digital cash, e-voting and e-cash. This station runs it on real RSA (512-bit — a stated reduction) without FDH padding (a simplification stated here and in SOURCES.md; real deployments use RSA-FDH or a blind signature over a curve).'
  },
  tryThis: { ar: '<b>جرّب:</b> اعمِ رسالة، خلّي البنك يوقّع، افك التعمية، وتحقّق. بعدين قارن اللي البنك شافه باللي معاك: الأرقام مختلفة تمامًا، والتوقيع صحيح.', en: '<b>Try this:</b> blind a message, let the bank sign, unblind it and verify. Then compare what the bank saw with what you hold: the numbers look unrelated and the signature still verifies.' },
  schematic: false,
  source: { label: 'Chaum (1982) "Blind signatures for untraceable payments"; RFC 9474 (RSA blind signatures)', url: 'https://www.rfc-editor.org/rfc/rfc9474' },

  init: function (api) {
    var st = api.stage({ ratio: 0.38 });
    var key = CR.rsaKeygen(256), n = key.n, e = key.e, d = key.d;
    var MSGS = ['coin #1', 'vote: yes', 'token A'];
    var mi = 0, m = null, r = null, blinded = null, blindSig = null, sig = null;

    var mState = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mV = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });

    function hex(bi) { var s = bi.toString(16); return s.length > 24 ? s.slice(0, 24) + '…' : s; }
    function reset() { m = CR.bytesToBig(CR.sha256(CR.utf8(MSGS[mi]))); r = null; blinded = null; blindSig = null; sig = null; draw(); }
    // العميل بيعمّي: m′ = m·r^e mod n
    function blind() {
      do { r = CR.bytesToBig(CR.sha256(CR.utf8('blind-' + Date.now() + '-' + Math.random()))); } while (r <= 1n || r >= n || CR.gcd(r, n) !== 1n);
      blinded = (m * CR.modPow(r, e, n)) % n;
      blindSig = null; sig = null; draw();
    }
    // البنك بيوقّع اللي شافه بس
    function bankSign() { if (blinded !== null) { blindSig = CR.modPow(blinded, d, n); sig = null; draw(); } }
    // العميل بيشيل العامل: s = s′·r⁻¹ mod n
    function unblind() { if (blindSig !== null) { sig = (blindSig * CR.modInv(r, n)) % n; draw(); } }
    function verify() { return sig !== null && CR.modPow(sig, e, n) === m; }

    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة', en: 'Message' }, value: '0',
      options: MSGS.map(function (s, i) { return { value: String(i), label: { ar: s, en: s } }; }),
      onchange: function (v) { mi = parseInt(v, 10); reset(); }
    });
    api.ui.button(api.panel, { label: { ar: '١) اعمِ الرسالة', en: '1) Blind it' }, primary: true, onclick: blind });
    api.ui.button(api.panel, { label: { ar: '٢) البنك يوقّع', en: '2) Bank signs' }, onclick: bankSign });
    api.ui.button(api.panel, { label: { ar: '٣) افك التعمية', en: '3) Unblind' }, onclick: unblind });
    api.ui.button(api.panel, { label: { ar: 'جلسة جديدة', en: 'New session' }, onclick: reset });
    CU.note(api.panel, api.t(
      '<b>ليه ده مش توقيع عادي؟</b> البنك شاف رقمًا لا علاقة له بالرسالة. لما العميل يصرف التوقيع، البنك مش عنده طريقة يربطه بالعملية اللي وقّعها.',
      '<b>Why not a normal signature?</b> The bank saw a number with no visible relation to the message. When the client spends it, the bank has no way to link it to the signing session.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      CU.label(ctx, api.t('مفتاح البنك: RSA-512، e=65537', 'bank key: RSA-512, e=65537') + '   ·   ' + api.t('الرسالة', 'message') + ': "' + MSGS[mi] + '"', x, y, '#93a6c0', { size: 10 });
      y += 24;
      CU.label(ctx, 'm  = H(' + api.t('الرسالة', 'message') + ') = ' + hex(m), x, y, '#cfd9ea', { size: 10 }); y += 20;
      CU.label(ctx, api.t('العميل اختار r عشوائي (مش هيتبعت للبنك)', 'client picked a random r (never sent)'), x, y, '#8ea0bb', { size: 9 }); y += 18;
      CU.label(ctx, "m' = m·r^e mod n = " + (blinded !== null ? hex(blinded) : '—'), x, y, '#f7b23f', { size: 10 }); y += 20;
      CU.label(ctx, api.t('البنك شاف ده بس ووقّع:', 'the bank saw only this and signed:') + ' s\' = ' + (blindSig !== null ? hex(blindSig) : '—'), x, y, '#9a8cf8', { size: 10 }); y += 22;
      CU.label(ctx, api.t('العميل شال العامل: s = s′·r⁻¹ = ', 'client removed the factor: s = s′·r⁻¹ = ') + (sig !== null ? hex(sig) : '—'), x, y, '#37d6c2', { size: 10 }); y += 24;
      var ok = verify();
      CU.label(ctx, ok ? api.t('✓ s^e mod n = m — توقيع صحيح على الرسالة الأصلية', '✓ s^e mod n = m — a valid signature on the original message')
        : api.t('التوقيع لسه ما اكتملش', 'the signature is not complete yet'), x, y, ok ? '#5bd97a' : '#8ea0bb', { size: 11 }); y += 22;
      CU.label(ctx, api.t('البنك يقدر يربط؟ لأ: m′ عشوائي تمامًا بالنسبة له، وr ما اتسربش.', 'Can the bank link it? No: m′ looks random to it and r never left the client.'), x, y, '#5d708c', { size: 9 });
      mState.set(sig !== null ? api.t('مكتمل', 'complete') : (blindSig !== null ? api.t('موقّع أعمى', 'blind-signed') : (blinded !== null ? api.t('معمّى', 'blinded') : api.t('جاهز', 'ready'))));
      mV.set(ok ? api.t('صحيح', 'valid') : '—');
    }

    api.setTakeaway(api.t(
      'التوقيع الأعمى بيفصل «مين وقّع» عن «على إيه». ده أساس النقود الرقمية: البنك يضمن القيمة من غير ما يعرف مين بيصرف.',
      'A blind signature separates "who signed" from "what was signed". That is the base of digital cash: the bank guarantees value without knowing who spends it.'));
    reset();
    // نعرض دورة كاملة جاهزة، والزرار بيسيبك تعيدها خطوة بخطوة
    blind(); bankSign(); unblind();
    api.anim(function () { draw(); });
  }
});
