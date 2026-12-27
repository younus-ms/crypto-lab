LAB.define({
  id: 'ecdsa', num: 42, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 18c4-12 14-12 18 0"/><path d="M9 12l3 3 4-6"/></svg>',
  title: { ar: 'التوقيع على منحنى: ECDSA خطوة بخطوة', en: 'Signing on a curve: ECDSA step by step' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'التوقيع رقمين (r, s) مربوطين بالرسالة والمفتاح. التحقق معادلة على المنحنى، مش مقارنة سرّ.', en: 'A signature is two numbers (r, s) bound to the message and the key. Verification is an equation on the curve, not a secret comparison.' },
  fact: {
    ar: 'ECDSA: بنختار nonce k عشوائي (أو حتمي)، نحسب R = k·G وr = R.x mod n، وبعدين s = k⁻¹(e + r·d) mod n، حيث e = هاش الرسالة وd المفتاح الخاص. التحقق: w = s⁻¹، u₁ = e·w، u₂ = r·w، ثم النقطة X = u₁·G + u₂·Q. لو X.x mod n = r، التوقيع صحيح — والمفتاح الخاص ما ظهرش في أي خطوة. أهم شرط: k فريد لكل توقيع. لو اتكرر، المفتاح الخاص بيتحل بمعادلتين (المحطة اللي بعدها).',
    en: 'ECDSA: pick a nonce k (random or deterministic), compute R = k·G and r = R.x mod n, then s = k⁻¹(e + r·d) mod n, where e is the message hash and d the private key. Verification: w = s⁻¹, u₁ = e·w, u₂ = r·w, then the point X = u₁·G + u₂·Q. If X.x mod n = r, the signature is valid, and the private key never appeared in any step. The one hard requirement: k must be unique per signature. Repeat it and the private key falls out of two equations, as the next station shows.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> وقّع نفس الرسالة مرتين بالـnonce الحتمي: نفس التوقيع. حوّل للعشوائي: توقيعين مختلفين، والاتنين بيتحققوا.',
    en: '<b>Try this:</b> sign the same message twice with the deterministic nonce: one signature. Switch to random: two different signatures, both verifying.'
  },
  schematic: false,
  source: { label: 'FIPS 186-5 §6.4 (ECDSA); RFC 6979 (deterministic nonces)', url: 'https://www.rfc-editor.org/rfc/rfc6979' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var kp = CR.ecKeypair();
    var msg = 'pay 50 to dana';
    var mode = 'det';
    var sig = null, sig2 = null;

    var mV = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });
    var mT = api.metric({ label: { ar: 'رسالة معدّلة', en: 'Edited message' } });
    var mSame = api.metric({ label: { ar: 'توقيعان متطابقان؟', en: 'Two signatures equal?' } });

    // توقيع بـnonce محددة (للعرض العشوائي)
    function signWith(msg, k) {
      var e = CR.bytesToBig(CR.sha256(CR.utf8(msg)));
      var R = CR.ecMul(k, CR.ecG());
      var n = CR.P256.n;
      var r = R.x % n;
      var s = (CR.modInv(k, n) * (e + r * kp.d)) % n;
      if (s < 0n) s += n;
      return { r: r, s: s, k: k };
    }
    function resign() {
      sig = CR.ecdsaSign(msg, kp.d);
      if (mode === 'det') sig2 = CR.ecdsaSign(msg, kp.d);
      else {
        var k = CR.bytesToBig(CR.rand(32)) % (CR.P256.n - 1n) + 1n;
        sig2 = signWith(msg, k);
      }
      draw();
    }
    api.ui.text(api.panel, { label: { ar: 'الرسالة', en: 'Message' }, value: msg, maxLength: 40, oninput: function (v) { msg = v; resign(); } });
    api.ui.segmented(api.panel, {
      label: { ar: 'مصدر الـnonce', en: 'Nonce source' }, value: 'det',
      options: [{ value: 'det', label: { ar: 'حتمي RFC 6979', en: 'RFC 6979' } }, { value: 'rnd', label: { ar: 'عشوائي', en: 'Random' } }],
      onchange: function (v) { mode = v; resign(); }
    });
    api.ui.button(api.panel, { label: { ar: 'وقّع من جديد', en: 'Sign again' }, onclick: resign });
    CU.note(api.panel, api.t(
      '<b>ليه الحتمي؟</b> لأن العشوائي لو اتكرر مرة واحدة (سيرفر ضعيف، جهاز اتلخبط) المفتاح بيتكسر. RFC 6979 بيشتق الـk من المفتاح والرسالة، فيبقى فريد بطبيعته ومفيش اعتماد على مولّد عشوائي.',
      '<b>Why deterministic?</b> Because one repeated random nonce (a weak server, a flaky device) breaks the key. RFC 6979 derives k from the key and the message, so it is unique by construction with no reliance on a random generator.'));

    function draw() {
      if (!sig) { sig = CR.ecdsaSign(msg, kp.d); sig2 = CR.ecdsaSign(msg, kp.d); }
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34;
      function line(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 150, y, color, { size: 10, mono: true });
        y += 22;
      }
      function hx(n) { return n.toString(16).slice(0, 26) + '…'; }

      line('Q = d·G', hx(kp.Q.x), '#37d6c2');
      line(api.t('التوقيع (r, s)', 'signature (r, s)'), hx(sig.r) + ', ' + hx(sig.s), '#f7b23f');

      // خطوات التحقق
      var n = CR.P256.n;
      var e = CR.bytesToBig(CR.sha256(CR.utf8(msg)));
      var wv = CR.modInv(sig.s, n);
      var u1 = (e * wv) % n, u2 = (sig.r * wv) % n;
      var X = CR.ecAdd(CR.ecMul(u1, CR.ecG()), CR.ecMul(u2, kp.Q));
      var okX = !X.inf && (X.x % n) === sig.r;
      y += 4;
      line('u₁ = e·s⁻¹', hx(u1), '#93a6c0');
      line('u₂ = r·s⁻¹', hx(u2), '#93a6c0');
      line(api.t('X = u₁·G + u₂·Q', 'X = u₁·G + u₂·Q'), hx(X.inf ? 0n : X.x), okX ? '#5bd97a' : '#ef6472');
      CU.label(ctx, okX ? api.t('X.x mod n = r  ✓  التوقيع سليم', 'X.x mod n = r  ✓  signature valid') : api.t('X.x ≠ r  ✗', 'X.x ≠ r  ✗'), x0, y + 4, okX ? '#5bd97a' : '#ef6472', { size: 10.5 });

      y += 30;
      CU.label(ctx, api.t('التوقيع التاني لنفس الرسالة', 'a second signature for the same message'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + hx(sig2.r) + ', ' + hx(sig2.s) + '\u202C', x0 + 150, y, mode === 'det' ? '#5bd97a' : '#4aa8e0', { size: 10, mono: true });

      var valid = CR.ecdsaVerify(msg, sig, kp.Q);
      var tampered = CR.ecdsaVerify(msg + '!', sig, kp.Q);
      mV.set(valid ? api.t('صحيح', 'valid') : api.t('مرفوض', 'rejected'));
      mV.tone(valid ? '#5bd97a' : '#ef6472');
      mT.set(!tampered ? api.t('مرفوض', 'rejected') : api.t('قبلها!', 'accepted!'));
      mT.tone(!tampered ? '#5bd97a' : '#ef6472');
      var same = sig.r === sig2.r && sig.s === sig2.s;
      mSame.set(same ? api.t('متطابقان', 'identical') : api.t('مختلفان', 'different'));
      mSame.tone(same ? '#5bd97a' : '#4aa8e0');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التوقيع بيجمع المفتاح والرسالة في رقمين، والتحقق معادلة. الـnonce هو النقطة الوحيدة اللي بتكسر النظام لو اتكررت — عشان كده RFC 6979.',
      '<b>Takeaway:</b> a signature folds the key and the message into two numbers, and verification is an equation. The nonce is the single point that breaks the system when repeated, which is why RFC 6979 exists.'));
    api.anim(function () { draw(); });
    resign();
  }
});
