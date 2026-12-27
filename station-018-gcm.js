LAB.define({
  id: 'gcm', num: 18, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3l7 3v6c0 4.2-2.9 7.6-7 9-4.1-1.4-7-4.8-7-9V6z"/><path d="M9 12l2.2 2.2L15.5 10"/></svg>',
  title: { ar: 'GCM: تشفير ومصادقة في خطوة', en: 'GCM: encryption and authentication together' },
  subtitle: { ar: 'أوضاع التشغيل', en: 'Block cipher modes' },
  card: { ar: 'CTR للسرّية + GHASH للوسم. تعديل بايت واحد في الشفرة أو في البيانات الإضافية بيلغي الوسم.', en: 'CTR for secrecy plus GHASH for the tag. One changed byte in the ciphertext or the associated data invalidates the tag.' },
  fact: {
    ar: 'GCM = CTR + GHASH. بيشفّر بالعدّاد (زي CTR) وبيحسب وسم 16 بايت على (البيانات الإضافية AAD + الشفرة + أطوالهم) بضرب في GF(2¹²⁸). الوسم بيتحسب كـ E(J0) ⊕ GHASH. النتيجة: لو اتغيّر بايت واحد في الشفرة أو في الـ AAD، الوسم بيفشل والفك بيترفض قبل ما يرجّع أي بيانات. الـ AAD بيتصادق عليه بدون ما يتشفّر (مثل ترويسات الحزمة). القاعدة الذهبية: مفتاح + nonce ما يتكرروش، لأن تكرار الـ nonce بيكسر الوسم نفسه (محطة 64).',
    en: 'GCM is CTR plus GHASH. It encrypts with a counter (like CTR) and computes a 16-byte tag over the associated data (AAD), the ciphertext and their lengths, using multiplication in GF(2¹²⁸). The tag is E(J0) ⊕ GHASH. The consequence: change one byte of ciphertext or AAD and the tag fails, so decryption is refused before any data is returned. AAD is authenticated without being encrypted (packet headers, for example). The golden rule is that key and nonce must never repeat, because nonce reuse breaks the tag itself (station 64).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر بايت في الشفرة وشوف الوسم بيتغيّر والفك بيترفض. بعدين غيّر حرف في الـ AAD — نفس النتيجة بدون ما الشفرة تتغيّر.',
    en: '<b>Try this:</b> flip a ciphertext byte and watch the tag change and decryption refuse, then edit the AAD: same refusal while the ciphertext stays the same.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38D — GCM and GMAC', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var key = CR.unhex('feffe9928665731c6d6a8f9467308308');
    var iv = CR.unhex('cafebabefacedbaddecaf888');
    var pt = CR.utf8('TRANSFER 500 EGP TO ACCOUNT 1234');
    var aad = CR.utf8('from=alice;to=bob;seq=7');
    var tamper = -1;

    var mTag = api.metric({ label: { ar: 'الوسم (أول 4 بايت)', en: 'Tag (first 4 bytes)' } });
    var mOk = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });
    var mWhere = api.metric({ label: { ar: 'مكان التعديل', en: 'Tampered' } });

    api.ui.slider(api.panel, {
      label: { ar: 'عدّل بايت رقم', en: 'Tamper byte' }, min: -1, max: pt.length - 1, step: 1, value: -1,
      format: function (v) { return v < 0 ? api.t('مفيش', 'none') : '#' + v; }, oninput: function (v) { tamper = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'عدّل في الـ AAD بدل الشفرة', en: 'Tamper the AAD instead' }, value: false,
      onLabel: { ar: 'AAD', en: 'AAD' }, offLabel: { ar: 'الشفرة', en: 'cipher' },
      onchange: function (v) { tamperAad = v; draw(); }
    });
    var tamperAad = false;
    CU.note(api.panel, api.t('<b>الترتيب مهم:</b> التحقق قبل الفك. لو التطبيق فك الأول وبعدين راجع الوسم، فقد التسريب حصل بالفعل — وده خطأ شائع في التنفيذ.', '<b>Order matters:</b> verify before decrypt. An application that decrypts first and checks the tag afterwards has already leaked, which is a common implementation mistake.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var g = CR.gcmEncrypt(key, iv, pt, aad);
      var ct = g.ct.slice(), aad2 = aad.slice();
      if (tamper >= 0) { if (tamperAad) aad2[Math.min(tamper, aad2.length - 1)] ^= 0x01; else ct[tamper] ^= 0x01; }
      var g2 = CR.gcmEncrypt(key, iv, pt, aad2);
      var check = CR.gcmDecrypt(key, iv, ct, g.tag, aad2);

      var x0 = 24, y0 = 50, cw = Math.min(18, (w - 60) / Math.max(pt.length, 24));
      CU.label(ctx, api.t('البيانات الإضافية AAD (بتتصادق، مش بتتشفّر)', 'Associated data (authenticated, not encrypted)'), x0, y0 - 8, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x0, y0, aad2, { cw: cw, ch: 17, cols: aad2.length, size: 9, color: '#9a8cf8', changed: tamperAad && tamper >= 0 ? [Math.min(tamper, aad2.length - 1)] : [] });
      CU.label(ctx, api.t('الشفرة', 'Ciphertext'), x0, y0 + 46, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x0, y0 + 54, ct, { cw: cw, ch: 17, cols: pt.length, size: 9, color: '#37d6c2', changed: !tamperAad && tamper >= 0 ? [tamper] : [] });
      CU.label(ctx, api.t('الوسم', 'Tag'), x0, y0 + 100, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x0, y0 + 108, g2.tag, { cw: 26, ch: 18, cols: 16, size: 9.5, color: '#5bd97a' });

      CU.label(ctx, check.ok ? api.t('الوسم مطابق — البيانات سليمة', 'tag matches — data intact') : api.t('الوسم مختلف — الفك مرفوض', 'tag differs — decryption refused'),
        x0, y0 + 148, check.ok ? '#5bd97a' : '#ef6472', { size: 11.5 });

      mTag.set(CR.hex(g2.tag).slice(0, 8));
      mOk.set(check.ok ? api.t('سليم', 'valid') : api.t('مرفوض', 'refused'));
      mOk.tone(check.ok ? '#5bd97a' : '#ef6472');
      mWhere.set(tamper < 0 ? api.t('لا', 'none') : (tamperAad ? 'AAD #' + tamper : 'CT #' + tamper));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> GCM بيخلي «التشفير» و«التأكد إن البيانات ما اتغيّرتش» خطوة واحدة. من غيره، التشفير لوحده ما بيحميش من التعديل — والتحقق لازم يكون قبل الاستخدام.',
      '<b>Takeaway:</b> GCM makes “encrypt” and “prove nothing changed” one step. Without it, encryption alone does not stop modification, and verification must happen before use.'));
    api.anim(function () { draw(); });
    draw();
  }
});
