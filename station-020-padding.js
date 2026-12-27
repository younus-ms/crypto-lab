LAB.define({
  id: 'padding', num: 20, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="7" width="9" height="10" rx="1.5"/><rect x="15" y="7" width="5" height="10" rx="1.5" stroke-dasharray="2 2"/></svg>',
  title: { ar: 'الحشو: البلوك لازم يكتمل', en: 'Padding: a block must be full' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'PKCS#7 بيضيف N بايت قيمتها N. الحشو الغلط بيرجّع خطأ — والخطأ ده لوحده بيبني هجوم كامل.', en: 'PKCS#7 appends N bytes each worth N. Bad padding returns an error, and that error alone builds a whole attack.' },
  fact: {
    ar: 'AES بيشتغل على بلوكات 16 بايت، فأي رسالة أقصر لازم تتكمّل. PKCS#7 بيضيف n بايت، كل واحد قيمته n، حيث n = 16 − (الطول mod 16). لو الطول مضاعف لـ16، بيتضاف بلوك كامل قيمته 16 (عشان الفك يبقى unambiguous). الفك بيتحقق: آخر بايت n، ولازم كل n بايت الأخيرة تساوي n. التحقق ده هو نقطة الضعف: لو التطبيق رجّع «حشو غلط» و«فك ناجح» بأشكال مختلفة (رسالة، كود خطأ، أو حتى وقت استجابة)، المهاجم بيقدر يفك الرسالة بايت بايت بدون ما يعرف المفتاح (padding oracle).',
    en: 'AES works on 16-byte blocks, so any shorter message must be completed. PKCS#7 appends n bytes each of value n, where n = 16 − (length mod 16). When the length is already a multiple of 16 a whole block of 16s is added, so decryption stays unambiguous. Decryption checks that the last byte is n and that the last n bytes all equal n. That check is the weak point: if an application signals “bad padding” and “decryption succeeded” differently (a message, an error code, even a timing difference), an attacker can decrypt the message byte by byte without the key. That is a padding oracle.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر طول الرسالة وشوف عدد بايتات الحشو بيتغيّر. ثم اعمل «حشو غلط» وشوف الفك بيرفض — وتذكّر إن الرفض ده لوحده معلومة.',
    en: '<b>Try this:</b> change the message length and watch the padding count change, then corrupt the padding and watch decryption refuse. Remember that the refusal itself is information.'
  },
  schematic: false,
  source: { label: 'RFC 5652 §6.3 — padding (and PKCS#7 note)', url: 'https://www.rfc-editor.org/rfc/rfc5652' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var msg = 'TRANSFER 500';
    var broken = false;

    var mPad = api.metric({ label: { ar: 'بايتات الحشو', en: 'Padding bytes' } });
    var mBlocks = api.metric({ label: { ar: 'عدد البلوكات', en: 'Blocks' } });
    var mCheck = api.metric({ label: { ar: 'نتيجة الفك', en: 'Unpad' } });

    api.ui.text(api.panel, { label: { ar: 'الرسالة', en: 'Message' }, value: msg, maxLength: 32, oninput: function (v) { msg = v; broken = false; draw(); } });
    CU.action(api.panel, api.t('اخرب الحشو', 'Corrupt the padding'), function () { broken = true; draw(); }, 'danger');
    CU.note(api.panel, api.t('<b>الحل:</b> ما ترجّعش سبب الفشل. رجّع «فشل» واحد لأي خطأ (حشو أو وسم)، أو استخدم GCM اللي بيرفض قبل الفك أصلًا. ده الفرق بين تنفيذ بيسرّب وتنفيذ سليم.', '<b>The fix:</b> never report why it failed. Return one generic failure for any error (padding or tag), or use GCM, which refuses before decrypting. That is the difference between a leaking implementation and a sound one.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var b = CR.utf8(msg), padded = CR.pad7(b);
      if (broken) padded = padded.slice();
      var check = CR.unpad7(padded);
      if (broken) { padded[padded.length - 1] = 0x0f; check = CR.unpad7(padded); }

      var x0 = 24, y0 = 54, cw = Math.min(24, (w - 60) / padded.length);
      CU.label(ctx, api.t('الرسالة + الحشو', 'message + padding'), x0, y0 - 10, '#93a6c0', { size: 10 });
      for (var i = 0; i < padded.length; i++) {
        var isPad = i >= b.length;
        var col = isPad ? (broken ? '#ef6472' : '#f7b23f') : '#37d6c2';
        CU.box(ctx, x0 + i * cw, y0, cw - 3, 22, col + '22', col + '77', 4);
        CU.label(ctx, padded[i].toString(16).toUpperCase().padStart(2, '0'), x0 + i * cw + (cw - 3) / 2, y0 + 15, col, { align: 'center', size: 9, mono: true });
      }
      // فواصل البلوكات
      for (i = 16; i < padded.length; i += 16) {
        ctx.strokeStyle = 'rgba(120,160,200,0.4)'; ctx.beginPath();
        ctx.moveTo(x0 + i * cw - 2, y0 - 4); ctx.lineTo(x0 + i * cw - 2, y0 + 26); ctx.stroke();
      }
      CU.label(ctx, api.t('الأخضر: الرسالة · البرتقالي: الحشو', 'green: message · amber: padding'), x0, y0 + 44, '#6b7f99', { size: 9.5 });

      CU.label(ctx, check.ok ? api.t('فك الحشو: نجح — الرسالة سليمة', 'unpad: valid — message intact')
        : api.t('فك الحشو: فشل — «حشو غلط»', 'unpad: invalid padding'),
        x0, y0 + 74, check.ok ? '#5bd97a' : '#ef6472', { size: 12 });

      mPad.set(String(padded.length - b.length));
      mBlocks.set(String(padded.length / 16));
      mCheck.set(check.ok ? api.t('نجح', 'valid') : api.t('فشل', 'invalid'));
      mCheck.tone(check.ok ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الحشو تفصيلة تنفيذ، والتفاصيل بتقتل: نفس الخوارزمية بتبقى آمنة أو مكسورة حسب ما التطبيق بيرد على خطأ الحشو. المحطة 63 بتعمل الهجوم كامل.',
      '<b>Takeaway:</b> Padding is an implementation detail, and details kill: the same cipher is safe or broken depending on how the application answers a padding error. Station 63 runs the full attack.'));
    api.anim(function () { draw(); });
    draw();
  }
});
