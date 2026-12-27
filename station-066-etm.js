LAB.define({
  id: 'etm', num: 66, category: 'defenses',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="7" height="8" rx="1"/><rect x="14" y="8" width="7" height="8" rx="1"/><path d="M10 12h4"/></svg>',
  title: { ar: 'التشفير ثم المصادقة — ولا العكس؟', en: 'Encrypt-then-MAC, or MAC-then-encrypt?' },
  subtitle: { ar: 'الدفاعات', en: 'Defenses' },
  card: { ar: 'لو المصادقة بعد التشفير، الخادم بيفك تشفير بيانات غير موثوقة. ولو قبلها، بيرفض من غير ما يفك.', en: 'Authenticate before decrypting and the server decrypts untrusted data. Authenticate first and it rejects without decrypting.' },
  fact: {
    ar: 'في MAC-then-encrypt الخادم بيفك التشفير الأول وبعدين يتحقق من MAC، فأي تعديل بيوصل للفك ومعاه أخطاء الحشو والوقت وكل مساحة الهجوم. في Encrypt-then-MAC بيتحقق من MAC على النص المشفّر الأول، والتعديل بيترفض فورًا. الترتيب الصح هو EtM أو AEAD (RFC 7366 لـTLS، SP 800-38D للأوضاع الموثّقة).',
    en: 'With MAC-then-encrypt the server decrypts first and checks the MAC second, so any modification reaches the decryption along with padding errors, timing and the whole attack surface. With encrypt-then-MAC the MAC is checked over the ciphertext first and a modification is rejected immediately. The right order is EtM or an AEAD mode (RFC 7366 for TLS, SP 800-38D for authenticated modes).'
  },
  tryThis: { ar: '<b>جرّب:</b> بدّل الترتيب و«عدّل بايت» — شوف الخادم بيفك تشفير قبل الرفض ولا لأ.', en: '<b>Try this:</b> switch the order and flip a byte. See whether the server decrypts before rejecting.' },
  schematic: false,
  source: { label: 'RFC 7366; NIST SP 800-38D; Bellare & Namprempre (2000)', url: 'https://www.rfc-editor.org/rfc/rfc7366' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var key = CR.utf8('0123456789abcdef'), macKey = CR.utf8('fedcba9876543210');
    var plain = 'amount=100&to=bob';
    var etm = true, tampered = false;

    var mOrder = api.metric({ label: { ar: 'الترتيب', en: 'Order' } });
    var mDec = api.metric({ label: { ar: 'فك تشفير', en: 'Decryptions' } });
    var mVerdict = api.metric({ label: { ar: 'النتيجة', en: 'Verdict' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'الترتيب', en: 'Order' }, value: true,
      onLabel: { ar: 'تشفير ثم MAC', en: 'encrypt-then-MAC' }, offLabel: { ar: 'MAC ثم تشفير', en: 'MAC-then-encrypt' },
      onchange: function (v) { etm = v; run(); }
    });
    api.ui.button(api.panel, { label: { ar: 'عدّل بايت', en: 'Flip a byte' }, primary: true, onclick: function () { tampered = !tampered; run(); } });

    function run() {
      var iv = CR.zeros(16);
      var ct = CR.cbcEncrypt(CR.utf8(plain), key, iv);
      var tag = CR.hmac(macKey, ct);
      if (tampered) { ct = ct.slice(); ct[3] ^= 0x01; }
      var steps = [], decrypted = 0, verdict = '', bad = false;
      if (etm) {
        var ok = CR.ctEqual(CR.hmac(macKey, ct), tag);
        steps.push({ ar: 'تحقق MAC على النص المشفّر', en: 'MAC check over the ciphertext', ok: ok });
        if (!ok) { verdict = api.t('مرفوض قبل أي فك تشفير', 'rejected before any decryption'); }
        else {
          steps.push({ ar: 'فك التشفير', en: 'decrypt', ok: true });
          decrypted++;
          verdict = api.t('مقبول: ' + CR.fromUtf8(CR.cbcDecrypt(ct, key, iv)), 'accepted: ' + CR.fromUtf8(CR.cbcDecrypt(ct, key, iv)));
        }
      } else {
        steps.push({ ar: 'فك التشفير', en: 'decrypt', ok: true });
        decrypted++;
        var pt = CR.fromUtf8(CR.cbcDecrypt(ct, key, iv));
        var ok2 = CR.ctEqual(CR.hmac(macKey, ct), tag);
        steps.push({ ar: 'تحقق MAC', en: 'MAC check', ok: ok2 });
        verdict = ok2 ? api.t('مقبول: ' + pt, 'accepted: ' + pt)
          : api.t('مرفوض — بس بعد فك ' + pt.length + ' بايت', 'rejected, but after decrypting ' + pt.length + ' bytes');
        bad = !ok2;
      }
      st._s = { ct: ct, tag: tag, steps: steps, verdict: verdict, decrypted: decrypted, bad: bad };
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var S = st._s, x = 26, y = 34;

      CU.label(ctx, api.t('الرسالة: ' + plain, 'message: ' + plain), x, y, '#93a6c0', { size: 10 });
      y += 22;
      CU.label(ctx, api.t('نص مشفّر', 'ciphertext'), x, y + 8, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 80, y, S.ct.slice(0, 10), { cw: 24, ch: 16, cols: 10, size: 8.5, color: tampered ? '#ef6472' : '#37d6c2' });
      y += 26;
      CU.label(ctx, api.t('الوسم', 'tag'), x, y + 8, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 80, y, S.tag.slice(0, 10), { cw: 24, ch: 16, cols: 10, size: 8.5, color: '#a78bfa' });

      y += 34;
      S.steps.forEach(function (l, i) {
        CU.label(ctx, (l.ok ? '✓ ' : '✗ ') + api.t(l.ar, l.en), x + 6, y + i * 18, l.ok ? '#5bd97a' : '#ef6472', { size: 10 });
      });
      y += S.steps.length * 18 + 12;
      var col = S.bad ? '#ef6472' : '#5bd97a';
      CU.box(ctx, x, y, Math.min(430, w - 60), 30, col + '18', col + '55', 7);
      CU.label(ctx, S.verdict, x + 14, y + 20, col, { size: 10 });

      mOrder.set(etm ? 'EtM' : 'MtE');
      mOrder.tone(etm ? '#5bd97a' : '#ef6472');
      mDec.set(String(S.decrypted));
      mDec.tone(S.decrypted && tampered ? '#ef6472' : '#5bd97a');
      mVerdict.set(tampered ? api.t('معطوب', 'tampered') : api.t('سليم', 'clean'));
      mVerdict.tone(tampered ? '#f7b23f' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الترتيب مش تفصيلة: تحقق من النص المشفّر الأول، وبعد كده افك — أو استخدم AEAD وخلص.',
      '<b>Takeaway:</b> order is not a detail: verify the ciphertext first and decrypt after, or use an AEAD mode and be done.'));
    api.anim(function () { draw(); });
    run();
  }
});
