LAB.define({
  id: 'hmac', num: 53, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/><path d="M11 7h5v6"/></svg>',
  title: { ar: 'HMAC: ليه هاشين أحسن من هاش', en: 'HMAC: why two hashes beat one' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'H(سرّ ‖ رسالة) بيسرّب الحالة الداخلية. HMAC بيلفّ الهاش في هاش تاني ويقفل الباب.', en: 'H(secret ‖ message) leaks the inner state. HMAC wraps the hash in another hash and closes that door.' },
  fact: {
    ar: 'HMAC: H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)). السرّ بيتحوّل لمفتاحين (ipad = 0x36، opad = 0x5c)، والهاش الداخلي بيتحسب الأول وبيتقفل، وبعدين بيتلفّ في هاش خارجي. ليه؟ لأن أي محاولة تمديد الطول (المحطة 32) بتصطدم بالهاش الخارجي اللي بيتحسب على نتيجة داخلية مش على رسالة. وHMAC بيثبت أمانه على أي دالة هاش معقولة، مش على SHA-256 بس. ده اللي بيستخدمه TLS وJWT (HS256) وكل توقيع متماثل.',
    en: 'HMAC is H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)). The key becomes two keys (ipad = 0x36, opad = 0x5c); the inner hash is computed and closed, then wrapped in an outer hash. Why does that help? Because any length extension (station 32) meets the outer hash, which is computed over an inner result rather than over a message. HMAC’s security proof rests on any reasonable hash, not just SHA-256. It is what TLS, JWT (HS256) and every symmetric signature uses.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الرسالة حرف وشوف المخرج بيتغيّر كله. غيّر المفتاح حرف وشوف نفس الحكاية. قارن مع H(سرّ ‖ رسالة) وشوف الفرق في البنية.',
    en: '<b>Try this:</b> change one character of the message and watch the output change entirely; do the same with the key. Compare with H(secret ‖ message) and see the structural difference.'
  },
  schematic: false,
  source: { label: 'RFC 2104 (HMAC); FIPS 198-1', url: 'https://www.rfc-editor.org/rfc/rfc2104' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var key = 'k3y', msg = 'transfer=100&to=bob';

    var mInner = api.metric({ label: { ar: 'الهاش الداخلي', en: 'Inner hash' } });
    var mOuter = api.metric({ label: { ar: 'HMAC', en: 'HMAC' } });
    var mNaive = api.metric({ label: { ar: 'H(سرّ ‖ رسالة)', en: 'H(secret ‖ msg)' } });

    api.ui.text(api.panel, { label: { ar: 'الرسالة', en: 'Message' }, value: msg, maxLength: 40, oninput: function (v) { msg = v; draw(); } });
    api.ui.text(api.panel, { label: { ar: 'المفتاح', en: 'Key' }, value: key, maxLength: 16, oninput: function (v) { key = v; draw(); } });
    CU.note(api.panel, api.t(
      '<b>ليه مش H(سرّ ‖ رسالة)؟</b> لأن ده هاش واحد على (سرّ ‖ رسالة): الحالة الداخلية بتطلع بره، وتمديد الطول شغّال. HMAC بيمنع ده بهاش تاني فوق.',
      '<b>Why not H(secret ‖ message)?</b> Because that is one hash over (secret ‖ message): the inner state escapes and length extension works. HMAC blocks it with a second hash on top.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var kb = CR.utf8(key);
      var k = kb.slice();
      while (k.length < 64) k.push(0);
      var ipad = k.map(function (b) { return b ^ 0x36; });
      var opad = k.map(function (b) { return b ^ 0x5c; });
      var inner = CR.sha256(ipad.concat(CR.utf8(msg)));
      var outer = CR.sha256(opad.concat(inner));
      var naive = CR.sha256(kb.concat(CR.utf8(msg)));

      var x0 = 26, y = 34;
      CU.label(ctx, api.t('١) المفتاح بعد الضبط لـ64 بايت', '1) the key padded to 64 bytes'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 10, k.slice(0, 16), { cw: 24, ch: 16, cols: 16, size: 8.5, color: '#6b7f99' });

      y += 40;
      CU.label(ctx, api.t('٢) ipad (⊕0x36) ثم الهاش الداخلي', '2) ipad (⊕0x36) then the inner hash'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 10, ipad.slice(0, 16), { cw: 24, ch: 16, cols: 16, size: 8.5, color: '#37d6c2' });
      CU.label(ctx, '\u202A' + CR.hex(inner).slice(0, 40) + '…\u202C', x0, y + 34, '#37d6c2', { size: 9.5, mono: true });

      y += 56;
      CU.label(ctx, api.t('٣) opad (⊕0x5c) ثم الهاش الخارجي = HMAC', '3) opad (⊕0x5c) then the outer hash = HMAC'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 10, opad.slice(0, 16), { cw: 24, ch: 16, cols: 16, size: 8.5, color: '#f7b23f' });
      CU.label(ctx, '\u202A' + CR.hex(outer) + '\u202C', x0, y + 34, '#5bd97a', { size: 10, mono: true });

      y += 60;
      CU.label(ctx, api.t('للمقارنة: هاش واحد على (سرّ ‖ رسالة)', 'for comparison: one hash over (secret ‖ message)'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + CR.hex(naive) + '\u202C', x0, y + 18, '#ef6472', { size: 10, mono: true });
      CU.label(ctx, api.t('ده هاش عادي — والحالة الداخلية بتطلع منه', 'an ordinary hash, and its inner state escapes'), x0, y + 36, '#6b7f99', { size: 9.5 });

      mInner.set('\u202A' + CR.hex(inner).slice(0, 10) + '…\u202C');
      mOuter.set('\u202A' + CR.hex(outer).slice(0, 10) + '…\u202C');
      mOuter.tone('#5bd97a');
      mNaive.set('\u202A' + CR.hex(naive).slice(0, 10) + '…\u202C');
      mNaive.tone('#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> لما تحتاج «توقيع متماثل»، HMAC هو الجواب. هاش بسيط على (سرّ ‖ رسالة) مش MAC، وبيتحوّل لهجوم تمديد طول.',
      '<b>Takeaway:</b> when you need a symmetric signature, HMAC is the answer. A plain hash over (secret ‖ message) is not a MAC, and it turns into a length-extension attack.'));
    api.anim(function () { draw(); });
    draw();
  }
});
