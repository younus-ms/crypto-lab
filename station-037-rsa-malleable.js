LAB.define({
  id: 'rsa-malleable', num: 37, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h6M14 12h6"/><path d="M10 9l3 3-3 3"/><path d="M14 9l3 3-3 3" opacity=".5"/></svg>',
  title: { ar: 'RSA الخام: الضرب بيضرب الرسالة', en: 'Textbook RSA: multiplying the ciphertext multiplies the message' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'C′ = C · rᵉ mod n بيفك لـ m·r — بدون المفتاح الخاص. الحشو (OAEP) هو اللي بيمنع ده.', en: 'C′ = C · rᵉ mod n decrypts to m·r, with no private key. OAEP padding is what stops it.' },
  fact: {
    ar: 'RSA الخام خاصية ضربية: (m·r)ᵉ = mᵉ · rᵉ mod n. فأي حد عنده المفتاح العام يقدر ياخد شفرة c، يضربها في rᵉ، ويبعت الناتج للسيرفر. السيرفر بيفك ويطلّع m·r بدل m — تغيير محكوم في الرسالة بدون معرفة مفتاح خاص ولا محتوى الرسالة. في تطبيق حقيقي: مبلغ 100 يتحوّل لـ 200 بضربه في 2، لو التطبيق فك رقم خام واستخدمه. الحل: OAEP (حشو عشوائي مربوط بالرسالة) قبل التشفير، والتوقيع على البيانات الحساسة — مش الاعتماد على سرّية RSA لوحده.',
    en: 'Raw RSA is multiplicative: (m·r)ᵉ = mᵉ · rᵉ mod n. Anyone holding the public key can take a ciphertext c, multiply it by rᵉ, and send the result to the server. The server decrypts and gets m·r instead of m: a controlled change to the message with no private key and no knowledge of its contents. In a real application, an amount of 100 becomes 200 by multiplying by 2, if the app decrypts a raw number and acts on it. The fix is OAEP (random padding bound to the message) before encrypting, and signing sensitive data rather than relying on RSA secrecy alone.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر معامل الضرب r وشوف المبلغ الناتج. لاحظ إن الشفرة الأصلية ما اتغيّرتش — الشفرة الجديدة واحدة تانية خالص.',
    en: '<b>Try this:</b> change the multiplier r and watch the amount that comes out. Notice the original ciphertext never changed: the new ciphertext is a different value entirely.'
  },
  schematic: false,
  source: { label: 'RSA-OAEP: RFC 8017 §7.1; Bleichenbacher (1998) on PKCS#1 v1.5', url: 'https://www.rfc-editor.org/rfc/rfc8017' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var K = CR.rsaKeygen(32, 65537n);
    var m = 100n, r = 2n;

    var mBefore = api.metric({ label: { ar: 'المبلغ الأصلي', en: 'Original amount' } });
    var mAfter = api.metric({ label: { ar: 'اللي السيرفر فكه', en: 'What the server got' } });
    var mKey = api.metric({ label: { ar: 'استخدم مفتاح خاص؟', en: 'Private key used?' } });

    api.ui.slider(api.panel, {
      label: { ar: 'معامل الضرب r', en: 'Multiplier r' }, min: 2, max: 9, step: 1, value: 2,
      oninput: function (v) { r = BigInt(v); draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الفكرة:</b> المهاجم مش بيفك حاجة — بيستخدم المفتاح العام (المتاح للكل) عشان يغيّر نتيجة الفك. ده «تعديل أعمى»: ما يعرفش m، لكنه يعرف إن الناتج m·r.',
      '<b>The idea:</b> the attacker decrypts nothing. They use the public key, available to anyone, to steer the result. It is a blind edit: they never learn m, only that the result is m·r.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var c = CR.rsaRaw(m, K.e, K.n);
      var re = CR.modPow(r, K.e, K.n);
      var cBad = (c * re) % K.n;
      var got = CR.rsaRaw(cBad, K.d, K.n);
      var x0 = 26, y = 36;

      function line(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10.5 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 190, y, color, { size: 11.5, mono: true });
        y += 26;
      }
      line(api.t('المبلغ الحقيقي m', 'the real amount m'), m.toString(), '#5bd97a');
      line(api.t('شفرة m (على السلك)', 'ciphertext of m (on the wire)'), c.toString(), '#37d6c2');
      line(api.t('المفتاح العام e, n', 'public key e, n'), K.e.toString() + ', ' + K.n.toString(), '#6b7f99');
      y += 4;
      line(api.t('rᵉ mod n', 'rᵉ mod n'), re.toString(), '#f7b23f');
      line(api.t('الشفرة المعدّلة C′ = C·rᵉ', 'edited ciphertext C′ = C·rᵉ'), cBad.toString(), '#ef6472');
      line(api.t('السيرفر فك → m·r', 'server decrypts → m·r'), got.toString(), '#ef6472');

      CU.box(ctx, x0, y + 6, Math.min(420, w - 60), 30, '#ef647218', '#ef647255', 7);
      CU.label(ctx, api.t('مبلغ ' + m.toString() + ' بقى ' + got.toString() + ' — من غير أي مفتاح خاص', 'an amount of ' + m.toString() + ' became ' + got.toString() + ' with no private key'), x0 + 14, y + 26, '#ef6472', { size: 11 });

      mBefore.set(m.toString());
      mAfter.set(got.toString());
      mAfter.tone('#ef6472');
      mKey.set(api.t('لا', 'no'));
      mKey.tone('#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RSA لوحده مش تشفير جاهز. OAEP للبيانات، والتوقيع للمصادقة، وأي «فك رقم واستخدمه» بدون حشو معرّض لتعديل أعمى.',
      '<b>Takeaway:</b> RSA alone is not a ready-made encryption scheme. OAEP for data, signatures for authentication, and any “decrypt a number and use it” path without padding is open to a blind edit.'));
    api.anim(function () { draw(); });
    draw();
  }
});
