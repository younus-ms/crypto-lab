LAB.define({
  id: 'rsa-sign', num: 39, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 17c3-6 5-9 8-9s4 3 8 3"/><path d="M6 20l3-3"/></svg>',
  title: { ar: 'التوقيع: التحقق لازم يفحص الشكل مش الحساب', en: 'Signatures: verification must check the shape, not just the arithmetic' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'أي رقم s بيعمل «توقيع» لحساب ما. اللي بيفرّق التوقيع الحقيقي هو بنية البلوك (00 01 FF… 00 + الهاش).', en: 'Any number s “signs” some value. What separates a real signature is the block structure: 00 01 FF… 00 plus the hash.' },
  fact: {
    ar: 'التوقيع بـ RSA: بناخد هاش الرسالة، نلفّه في DigestInfo، نحطّه في بلوك 00 01 ‖ FF…FF ‖ 00 ‖ DigestInfo، ونرفع البلوك للأس d. التحقق: نرفع التوقيع للأس e ونقارن البلوك بالمتوقع. من غير فحص البنية، أي رقم s بيعتبر «توقيع صحيح» لقيمة m = sᵉ mod n — لأن المعادلة نفسها بتتحقق دايمًا. ده اسمه تزوير وجودي (existential forgery): المهاجم ما يوقّعش رسالة يختارها، لكنه يطلّع توقيعًا صحيحًا لقيمة عشوائية، وده خطير لو التطبيق مش بيفحص البلوك كويس. عشان كده المعايير بتشترط الحشو + الهاش + مقارنة كاملة للبلوك.',
    en: 'RSA signing: hash the message, wrap the hash in DigestInfo, build the block 00 01 ‖ FF…FF ‖ 00 ‖ DigestInfo, and raise the block to the power d. Verification raises the signature to e and compares the block with the expected one. Without a structure check, any number s counts as a “valid signature” for the value m = sᵉ mod n, because the equation itself always holds. That is an existential forgery: the attacker cannot sign a message they choose, but they can produce a valid signature for some random value, which is dangerous when an application does not check the block properly. Standards therefore require padding, hashing and a full block comparison.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> وقّع رسالة وتحقق — صح. غيّر حرف في الرسالة — التحقق بيفشل. بعدين شوف التزوير: رقم عشوائي «بيتحقق» حسابيًا، لكن البلوك بتاعه مش بلوك توقيع.',
    en: '<b>Try this:</b> sign a message and verify: it passes. Change one letter: verification fails. Then look at the forgery: a random number “verifies” arithmetically, but its block is not a signature block.'
  },
  schematic: false,
  source: { label: 'RFC 8017 §8.2 (RSASSA-PKCS1-v1_5); FIPS 186-5', url: 'https://www.rfc-editor.org/rfc/rfc8017' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var K = CR.rsaKeygen(256, 65537n);        // n بحجم 512 بت = 64 بايت
    var k = Math.ceil(K.n.toString(2).length / 8);
    var msg = 'transfer 100 to bob';
    var sig = CR.rsaSign(msg, K.d, K.n);

    var mGood = api.metric({ label: { ar: 'توقيع صحيح', en: 'Valid signature' } });
    var mBad = api.metric({ label: { ar: 'رسالة معدّلة', en: 'Edited message' } });
    var mForg = api.metric({ label: { ar: 'تزوير وجودي', en: 'Existential forgery' } });

    api.ui.text(api.panel, { label: { ar: 'الرسالة', en: 'Message' }, value: msg, maxLength: 40, oninput: function (v) { msg = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع الرسالة الحالية', en: 'Sign the current message' }, onclick: function () { sig = CR.rsaSign(msg, K.d, K.n); draw(); } });
    CU.note(api.panel, api.t(
      '<b>ليه الهاش؟</b> التوقيع على الهاش بيخلّي التوقيع ثابت الطول مهما طالت الرسالة، وبيخليك توقّع بيانات ضخمة بدون تقسيمها.',
      '<b>Why hash?</b> Signing the hash keeps the signature one fixed size whatever the message length, and lets you sign huge data without splitting it.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34, cw = Math.min(11, (w - 70) / k);
      var good = sig ? CR.rsaVerify(msg, sig, K.e, K.n) : false;
      var tampered = sig ? CR.rsaVerify(msg + '!', sig, K.e, K.n) : false;
      var em = sig ? CR.bigToBytes(CR.modPow(sig, K.e, K.n), k) : [];

      CU.label(ctx, api.t('بلوك التوقيع بعد التحقق (00 01 ‖ FF… ‖ 00 ‖ DigestInfo)', 'signature block after verification (00 01 ‖ FF… ‖ 00 ‖ DigestInfo)'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 10, em, { cw: cw, ch: 16, cols: 33, size: 7.5, color: '#37d6c2' });
      y += 26 + Math.ceil(k / 32) * 16;

      // تزوير وجودي: رقم عشوائي s، وقيمته m' = s^e
      var s = CR.bytesToBig(CR.rand(8)) % (K.n - 3n) + 2n;
      var mForged = CR.rsaRaw(s, K.e, K.n);
      var emF = CR.bigToBytes(mForged, k);
      var looksReal = emF[0] === 0 && emF[1] === 1;

      CU.label(ctx, api.t('تزوير: رقم عشوائي s «يتحقق» حسابيًا', 'forgery: a random s “verifies” arithmetically'), x0, y + 6, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + 's = ' + s.toString().slice(0, 24) + '…\u202C', x0, y + 24, '#f7b23f', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'm′ = s^e mod n = ' + mForged.toString().slice(0, 24) + '…\u202C', x0, y + 42, '#f7b23f', { size: 10.5, mono: true });
      CU.hexGrid(ctx, x0, y + 52, emF.slice(0, 32), { cw: cw, ch: 16, cols: 33, size: 7.5, color: looksReal ? '#5bd97a' : '#ef6472' });
      CU.label(ctx, looksReal
        ? api.t('البلوك شكله سليم — كارثة', 'the block looks valid — a disaster')
        : api.t('البلوك مش بلوك توقيع: البداية مش 00 01', 'not a signature block: it does not start with 00 01'),
        x0, y + 78, looksReal ? '#5bd97a' : '#ef6472', { size: 10.5 });

      mGood.set(good ? api.t('صحيح', 'valid') : api.t('مرفوض', 'rejected'));
      mGood.tone(good ? '#5bd97a' : '#ef6472');
      mBad.set(!tampered ? api.t('مرفوض', 'rejected') : api.t('قبلها!', 'accepted!'));
      mBad.tone(!tampered ? '#5bd97a' : '#ef6472');
      mForg.set(api.t('حسابيًا صحيح', 'true by arithmetic'));
      mForg.tone('#f7b23f');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التحقق مش «هل sᵉ يساوي m» — التحقق هو فحص البلوك كامل: الحشو، الهاش، والطول. أي مكتبة بتقبل بلوك بدون فحص بنيوي بتقبل تزوير.',
      '<b>Takeaway:</b> verification is not “does sᵉ equal m”. It is a check of the whole block: padding, hash and length. Any library that accepts a block without the structure check accepts forgeries.'));
    api.anim(function () { draw(); });
    draw();
  }
});
