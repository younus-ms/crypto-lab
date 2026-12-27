LAB.define({
  id: 'ctr', num: 17, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h16"/><path d="M8 8l-4 4 4 4M16 8l4 4-4 4"/></svg>',
  title: { ar: 'CTR: بنشفر عدّاد ونستخدم الناتج', en: 'CTR: encrypt a counter, XOR the output' },
  subtitle: { ar: 'أوضاع التشغيل', en: 'Block cipher modes' },
  card: { ar: 'مفيش حشو، والطول زي ما هو. بس لو استخدمت نفس nonce والعدّاد مرتين، الشفرة بتتكرر.', en: 'No padding, same length as the input. Reuse the same nonce and counter and the keystream repeats.' },
  fact: {
    ar: 'CTR بيحوّل البلوك شيفر إلى تيار: بيشفّر عدّاد (nonce + عداد) وينتج keystream، وبعدين XOR مع البيانات. مميزاته: متوازي، بيشتغل على أي طول، ومحتاجش حشو. شرطه الوحيد الحاسم: (المفتاح، nonce، العدّاد) ما يتكرروش أبدًا. لو اتكروا، نفس الـ keystream بيرجع، وC₁ ⊕ C₂ = P₁ ⊕ P₂ — يعني المفتاح اختفى من المعادلة.',
    en: 'CTR turns a block cipher into a stream: it encrypts a counter (nonce plus counter) to produce a keystream and XORs that with the data. It is parallelisable, works at any length and needs no padding. Its one critical condition: the tuple (key, nonce, counter) must never repeat. If it does, the same keystream returns and C₁ ⊕ C₂ = P₁ ⊕ P₂, which removes the key from the equation entirely.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الـ nonce وشوف الـ keystream كله بيتغيّر. بعدين رجّع نفس الـ nonce للنصين — هتلاقي نفس التيار، وده اللي بيكسر التشفير.',
    en: '<b>Try this:</b> change the nonce and watch the whole keystream change, then reuse the same nonce for both messages: the same stream returns, and that is the break.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38A §6.5 — CTR mode', url: 'https://csrc.nist.gov/pubs/sp/800/38/a/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var nonce = CR.unhex('000102030405060708090a0b');
    var reuse = false;
    var p1 = CR.utf8('TRANSFER 1000 USD'), p2 = CR.utf8('TRANSFER 9000 USD');

    var mKS = api.metric({ label: { ar: 'طول التيار', en: 'Keystream bytes' } });
    var mRep = api.metric({ label: { ar: 'تكرار التيار', en: 'Stream repeated?' } });
    var mLeak = api.metric({ label: { ar: 'المكشوف', en: 'Leaked' } });

    api.ui.slider(api.panel, {
      label: { ar: 'nonce (آخر بايت)', en: 'nonce (last byte)' }, min: 0, max: 255, step: 1, value: nonce[11],
      format: function (v) { return v.toString(16).toUpperCase().padStart(2, '0'); }, oninput: function (v) { nonce[11] = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'أعد استخدام نفس الـ nonce للرسالتين', en: 'Reuse the same nonce for both' }, value: false,
      onLabel: { ar: 'مُعاد', en: 'reused' }, offLabel: { ar: 'مختلف', en: 'distinct' },
      onchange: function (v) { reuse = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>العدّاد مش سرّ:</b> قيمته معروفة، والأمان كله في إن التيار ما يتكررش. عدّاد 32 بت مع 96 بت nonce = 2³² بلوك = 64 جيجابايت قبل ما يلف — عشان كده التطبيقات بتراقب العدّاد.', '<b>The counter is not secret:</b> its value is public; the whole security rests on the stream never repeating. A 32-bit counter with a 96-bit nonce gives 2³² blocks = 64 GB before wrap, so implementations track it.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var n1 = nonce.slice(), n2 = nonce.slice();
      if (reuse) n2 = nonce.slice();
      else n2 = nonce.map(function (b, i) { return i === 11 ? (b + 1) % 256 : b; });
      var c1 = CR.ctrCrypt(key, n1, p1, 1), c2 = CR.ctrCrypt(key, n2, p2, 1);
      var ks1 = CR.ctrCrypt(key, n1, CR.zeros(p1.length), 1);
      var ks2 = CR.ctrCrypt(key, n2, CR.zeros(p2.length), 1);
      var x = CR.xor(c1, c2);

      var x0 = 24, y0 = 56, cw = Math.min(20, (w - 60) / p1.length);
      function row(y, label, bytes, color, changed) {
        CU.label(ctx, label, x0, y - 6, '#6b7f99', { size: 9.5 });
        CU.hexGrid(ctx, x0, y, bytes, { cw: cw, ch: 18, cols: bytes.length, size: 9, color: color, changed: changed, changeColor: '#ef6472' });
      }
      row(y0, api.t('nonce ١ + عدّاد', 'nonce 1 + counter'), n1.concat([0, 0, 0, 1]), '#9a8cf8');
      row(y0 + 40, 'keystream ١', ks1, '#37d6c2');
      row(y0 + 80, api.t('nonce ٢ + عدّاد', 'nonce 2 + counter'), n2.concat([0, 0, 0, 1]), '#9a8cf8');
      row(y0 + 120, 'keystream ٢', ks2, '#37d6c2', reuse ? ks2.map(function (_, i) { return i; }) : []);
      row(y0 + 160, 'C1', c1, '#eaf1fa');
      row(y0 + 200, 'C2', c2, '#eaf1fa');
      row(y0 + 240, 'C1 ⊕ C2 = P1 ⊕ P2', x, reuse ? x.map(function (_, i) { return i; }) : [], '#ef6472');

      var readable = x.map(function (b) { return (b >= 32 && b < 127) ? String.fromCharCode(b) : '·'; }).join('');
      CU.label(ctx, api.t('المكشوف: ' + readable, 'Exposed: ' + readable), x0, h - 22, reuse ? '#ef6472' : '#5bd97a', { size: 11, mono: true });

      mKS.set(String(ks1.length));
      mRep.set(reuse ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      mRep.tone(reuse ? '#ef6472' : '#5bd97a');
      mLeak.set(reuse ? api.t('P1⊕P2', 'P1⊕P2') : api.t('لا شيء', 'nothing'));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> CTR قوي ومرن، وكل أمانه في «الـ nonce ما يتكررش». مفيش مصادقة فيه: أي تعديل في الشفرة بيعدّل النص بنفس المكان — عشان كده GCM بيضيف وسم.',
      '<b>Takeaway:</b> CTR is strong and flexible, and all of its security rests on never repeating a nonce. It has no authentication: any ciphertext edit edits the plaintext in place, which is why GCM adds a tag.'));
    api.anim(function () { draw(); });
    draw();
  }
});
