LAB.define({
  id: 'hkdf', num: 54, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h6M10 12l4-5h6M10 12l4 5h6"/><circle cx="4" cy="12" r="1.4"/></svg>',
  title: { ar: 'HKDF: من سرّ واحد لمفاتيح كتير', en: 'HKDF: one secret, many keys' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'استخراج بمِلح، وبعدين توسيع بمعلومة سياق — كل مفتاح مربوط بغرضه.', en: 'Extract with a salt, then expand with context info, so every key is bound to its purpose.' },
  fact: {
    ar: 'HKDF مرحلتين: Extract بياخد أي مادة مفتاح (حتى لو مش موزّعة بالتساوي) ومِلح، وبيطلع PRK عبر HMAC. Expand بياخد PRK ومعلومة سياق (info) وبيطلع بايتات بأي طول عبر T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i). لو استخدمت نفس السرّ في مكانين من غير فصل، تسريب واحد بيوقع الاتنين. الـinfo هو الفصل: «tls13 key» مش «tls13 iv».',
    en: 'HKDF has two stages. Extract takes any key material (even non-uniform) plus a salt and produces a PRK through HMAC. Expand takes the PRK and context info and produces any length of output via T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i). Reuse one secret in two places without separation and one leak breaks both. Info is the separation: “tls13 key”, not “tls13 iv”.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر <code>info</code> من «tls13 key» لـ«tls13 iv» — نفس الـPRK، ومخرج مختلف تمامًا. ده الفصل بين المفاتيح.',
    en: '<b>Try this:</b> change <code>info</code> from “tls13 key” to “tls13 iv”. Same PRK, completely different output. That is key separation.'
  },
  schematic: false,
  source: { label: 'RFC 5869 (HKDF)', url: 'https://www.rfc-editor.org/rfc/rfc5869' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var ikm = 'shared secret from ECDH', salt = 'client+server nonces', info = 'tls13 key';
    var outLen = 48;

    var mPrk = api.metric({ label: { ar: 'PRK', en: 'PRK' } });
    var mBlocks = api.metric({ label: { ar: 'بلوكات', en: 'Blocks' } });
    var mOkm = api.metric({ label: { ar: 'طول المخرج', en: 'Output' } });

    api.ui.text(api.panel, { label: { ar: 'معلومة السياق (info)', en: 'Context info' }, value: info, maxLength: 28, oninput: function (v) { info = v; draw(); } });
    api.ui.slider(api.panel, { label: { ar: 'طول المخرج (بايت)', en: 'Output length (bytes)' }, min: 16, max: 96, step: 8, value: outLen, format: function (v) { return v + ' B'; }, oninput: function (v) { outLen = v; draw(); } });
    CU.note(api.panel, api.t(
      '<b>ليه مش هاش عادي؟</b> هاش على (سرّ ‖ سياق) بيدّي مخرج بس مش مفتاح موزّع، وتمديد الطول بيرجّعك لنفس مشكلة المحطة 32. HKDF مبني على HMAC فبياخد أمانه.',
      '<b>Why not a plain hash?</b> A hash over (secret ‖ context) gives output but not a well-distributed key, and length extension takes you back to station 32. HKDF is built on HMAC, so it inherits HMAC’s security.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var prk = CR.hmac(CR.utf8(salt), CR.utf8(ikm));
      var nBlocks = Math.ceil(outLen / 32);
      var blocks = [], prev = [], okm = [];
      for (var i = 1; i <= nBlocks; i++) {
        prev = CR.hmac(prk, prev.concat(CR.utf8(info), [i]));
        blocks.push(prev.slice());
        okm = okm.concat(prev);
      }
      okm = okm.slice(0, outLen);

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('١) Extract: PRK = HMAC(مِلح, مادة المفتاح)', '1) Extract: PRK = HMAC(salt, key material)'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 12, prk.slice(0, 32), { cw: 22, ch: 16, cols: 16, size: 8.5, color: '#37d6c2' });

      y += 56;
      CU.label(ctx, api.t('٢) Expand: T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)', '2) Expand: T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)'), x0, y, '#93a6c0', { size: 10 });
      y += 8;
      blocks.forEach(function (b, idx) {
        CU.label(ctx, 'T(' + (idx + 1) + ')', x0, y + 20 + idx * 20, '#6b7f99', { size: 9 });
        CU.hexGrid(ctx, x0 + 34, y + 10 + idx * 20, b.slice(0, 12), { cw: 22, ch: 15, cols: 12, size: 8, color: '#a78bfa' });
        CU.label(ctx, '\u202A' + CR.hex(b).slice(0, 16) + '…\u202C', x0 + 34 + 12 * 22 + 10, y + 20 + idx * 20, '#6b7f99', { size: 8.5, mono: true });
      });

      y += 22 + blocks.length * 20 + 12;
      CU.label(ctx, api.t('٣) المخرج (أول ' + outLen + ' بايت)', '3) output (first ' + outLen + ' bytes)'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 12, okm.slice(0, 24), { cw: 22, ch: 16, cols: 16, size: 8.5, color: '#5bd97a' });

      mPrk.set('\u202A' + CR.hex(prk).slice(0, 8) + '…\u202C');
      mBlocks.set(String(nBlocks));
      mOkm.set(outLen + ' B');
      mOkm.tone('#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفتاح واحد لكل غرض = غلط. Extract مرة، Expand لكل غرض بـinfo مختلف، ومفتاح مسرّب ما بيسقطش الباقي.',
      '<b>Takeaway:</b> one key for every purpose is wrong. Extract once, Expand per purpose with different info, and a leaked key does not bring down the rest.'));
    api.anim(function () { draw(); });
    draw();
  }
});
