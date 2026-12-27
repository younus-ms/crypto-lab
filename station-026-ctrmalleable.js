LAB.define({
  id: 'ctr-malleable', num: 26, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h6M15 12h6"/><path d="M9 8l3 4-3 4M15 8l-3 4 3 4"/></svg>',
  title: { ar: 'CTR قابل للتعديل: نفس البت، نفس المكان', en: 'CTR is malleable: same bit, same place' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'قلب بت في الشفرة بيقلب نفس البت في النص — بدقة، وبدون المفتاح.', en: 'Flipping a bit in the ciphertext flips the same bit in the plaintext, precisely and without the key.' },
  fact: {
    ar: 'في CTR: C = P ⊕ KS. لو غيّرت بت في C، نفس البت في P بيتغيّر — مفيش أي «تشتيت» زي ما بيحصل في CBC. الهجوم ده خطير في البيانات اللي فيها أرقام أو أعلام: «AMOUNT=100» بتبقى «AMOUNT=900» بتغيير بتين، والمهاجم مش محتاج مفتاح ولا يعرف بقية الرسالة. الحل الوحيد: مصادقة (GCM أو HMAC على الشفرة) قبل الاستخدام.',
    en: 'In CTR, C = P ⊕ KS. Change a bit in C and the same bit in P changes: there is none of the scrambling CBC gives you. That is dangerous for data holding numbers or flags: “AMOUNT=100” becomes “AMOUNT=900” with two flipped bits, with no key and no knowledge of the rest of the message. The only fix is authentication (GCM, or an HMAC over the ciphertext) before use.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك موضع البت وشوف الرقم بيتغيّر. اضغط «عدّل كل الأرقام» وشوف المبلغ بيتحوّل لرقم تاني.',
    en: '<b>Try this:</b> move the bit position and watch the digit change, then press “edit the digits” and watch the amount turn into another number.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38A §6.5; AEAD guidance in SP 800-38D', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var nonce = CR.unhex('000102030405060708090a0b');
    var msg = 'PAY=000100;TO=ACC7';
    var bit = 0;

    var mBit = api.metric({ label: { ar: 'البت المقلوب', en: 'Bit flipped' } });
    var mVal = api.metric({ label: { ar: 'القيمة بعد', en: 'Value after' } });
    var mIntact = api.metric({ label: { ar: 'الرسالة سليمة؟', en: 'Message intact?' } });

    api.ui.slider(api.panel, {
      label: { ar: 'موضع البت', en: 'Bit position' }, min: 0, max: 7, step: 1, value: 0,
      format: function (v) { return api.t('بت ' + v, 'bit ' + v); }, oninput: function (v) { bit = v; draw(); }
    });
    CU.action(api.panel, api.t('عدّل كل أرقام المبلغ', 'Edit every amount digit'), function () { bit = 1; draw(); }, 'danger');
    CU.note(api.panel, api.t('<b>الفرق عن CBC:</b> في CBC قلب البت بيلخبط البلوك كله وبيغيّر بت في اللي بعده. في CTR التأثير دقيق: بت واحد في الشفرة = بت واحد في النص. ده مفيد لو عايز تحكم دقيق، وخطر لو البيانات بتتحكم في فلوس.', '<b>Difference from CBC:</b> in CBC a flipped bit garbles its block and flips a bit in the next. In CTR the effect is surgical: one ciphertext bit is one plaintext bit. Useful for precise control, dangerous when the data moves money.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var pt = CR.utf8(msg), ct = CR.ctrCrypt(key, nonce, pt, 1);
      var tampered = ct.slice(), digitPos = msg.indexOf('0');
      // نقلب البت في أول رقم من المبلغ
      tampered[digitPos] ^= (1 << bit);
      var dec = CR.ctrCrypt(key, nonce, tampered, 1);
      var out = dec.map(function (b) { return (b >= 32 && b < 127) ? String.fromCharCode(b) : '·'; }).join('');

      var x0 = 24, y0 = 54, cw = Math.min(22, (w - 60) / pt.length);
      CU.label(ctx, api.t('الشفرة', 'ciphertext'), x0, y0 - 10, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y0, tampered, { cw: cw, ch: 17, cols: pt.length, size: 9, color: '#37d6c2', changed: [digitPos] });
      CU.label(ctx, api.t('النص بعد الفك', 'plaintext after decryption'), x0, y0 + 46, '#93a6c0', { size: 10 });
      for (var i = 0; i < out.length; i++) {
        CU.label(ctx, out[i], x0 + i * cw, y0 + 66, i === digitPos ? '#ef6472' : '#eaf1fa', { size: 11, mono: true });
      }
      CU.label(ctx, api.t('قبل: ', 'before: ') + msg, x0, y0 + 96, '#93a6c0', { size: 11, mono: true });
      CU.label(ctx, api.t('بعد: ', 'after:  ') + out, x0, y0 + 114, '#ef6472', { size: 11, mono: true });

      mBit.set(String(bit));
      mVal.set((out.match(/PAY=(\d+)/) || [])[1] || '—');
      mIntact.set(out === msg ? api.t('سليمة', 'intact') : api.t('معدّلة', 'edited'));
      mIntact.tone(out === msg ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير بدون مصادقة = نص قابل للتعديل بدقة. GCM موجود عشان يقفل الباب ده، وأي تطبيق بياخد قرار على بيانات مش متصادق عليها معرّض.',
      '<b>Takeaway:</b> Encryption without authentication is precisely editable text. GCM exists to close that door, and any application that decides on unauthenticated data is exposed.'));
    api.anim(function () { draw(); });
    draw();
  }
});
