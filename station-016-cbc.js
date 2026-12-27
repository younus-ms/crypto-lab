LAB.define({
  id: 'cbc', num: 16, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h5l3 4-3 4H3"/><path d="M11 8h5l3 4-3 4h-5"/><path d="M21 12h1"/></svg>',
  title: { ar: 'CBC: كل بلوك بيعتمد على اللي قبله', en: 'CBC: every block depends on the one before' },
  subtitle: { ar: 'أوضاع التشغيل', en: 'Block cipher modes' },
  card: { ar: 'بلوك XOR مع الشفرة السابقة قبل التشفير. تغيير الـ IV بيغيّر الرسالة كلها — وتغيير بايت واحد بيكسر بلوك ويلخبط اللي بعده.', en: 'Each block is XORed with the previous ciphertext before encryption. Changing the IV changes everything; flipping one byte breaks one block and garbles the next.' },
  fact: {
    ar: 'في CBC: C₁ = E(P₁ ⊕ IV)، وCᵢ = E(Pᵢ ⊕ Cᵢ₋₁). النتيجة إن نفس البلوك في مواضع مختلفة بيطلع شفرة مختلفة، والتكرار بيختفي. الـ IV لازم يكون عشوائي وغير متوقّع لكل رسالة، لكنه مش سرّ (بيتبعت مع الشفرة). العيب المعروف: لو غيّرت بايت في بلوك شفرة، البلوك المقابل بيتلخبط تمامًا، والبلوك اللي بعده بيتغيّر فيه نفس البت بالظبط — وده أساس هجوم CBC bit-flipping.',
    en: 'In CBC, C₁ = E(P₁ ⊕ IV) and Cᵢ = E(Pᵢ ⊕ Cᵢ₋₁). The same plaintext block therefore encrypts differently at different positions and repetition disappears. The IV must be random and unpredictable per message, but it is not secret (it travels with the ciphertext). The known weakness: flipping a byte in a ciphertext block garbles that block completely and flips exactly the same bit in the next block, which is the basis of the CBC bit-flipping attack.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الـ IV بايت واحد وشوف الشفرة كلها بتتغيّر. بعدين قلّد قلب بايت في البلوك التاني وشوف البلوك التالت بيتغيّر في نفس المكان.',
    en: '<b>Try this:</b> change one IV byte and watch the whole ciphertext change, then flip a byte in the second ciphertext block and watch the third plaintext block change in exactly that spot.'
  },
  schematic: true,
  source: { label: 'NIST SP 800-38A §6.2 — CBC mode', url: 'https://csrc.nist.gov/pubs/sp/800/38/a/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = CR.unhex('0f0e0d0c0b0a09080706050403020100');
    var plain = CR.utf8('ATTACK AT DAWN!!ATTACK AT DAWN!!');
    var flip = -1;

    var mSame = api.metric({ label: { ar: 'بلوكات متساوية في النص', en: 'Equal plaintext blocks' } });
    var mOut = api.metric({ label: { ar: 'بلوكات متساوية في الشفرة', en: 'Equal ciphertext blocks' } });
    var mFlip = api.metric({ label: { ar: 'بايتات متأثرة بالفك', en: 'Bytes changed after flip' } });

    api.ui.slider(api.panel, {
      label: { ar: 'بايت الـ IV', en: 'IV byte' }, min: 0, max: 15, step: 1, value: 0,
      format: function (v) { return '#' + v; }, oninput: function (v) { iv[v] = (iv[v] + 1) % 256; draw(); }
    });
    CU.action(api.panel, api.t('اقلب بت في البلوك الثاني', 'Flip a bit in block 2'), function () { flip = flip === -1 ? 0 : -1; draw(); }, 'danger');
    CU.note(api.panel, api.t('<b>ليه الـ IV مش سرّ؟</b> لأنه بيتبعت مع الشفرة. اللي بيهم إنه ما يتوقعش: لو المهاجم يعرف الـ IV قبل التشفير، يقدر يعمل هجوم «chosen plaintext» ويقارن.', '<b>Why the IV is not secret:</b> it travels with the ciphertext. What matters is that it is unpredictable; a predictable IV enables chosen-plaintext comparisons.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var k = CR.aesExpand(key), prev = iv.slice(), ct = [];
      for (var i = 0; i < plain.length; i += 16) {
        var blk = plain.slice(i, i + 16);
        var c = CR.aesEncryptBlock(k, CR.xor(blk, prev));
        ct.push(c); prev = c;
      }
      var shown = ct.slice();
      if (flip >= 0) { shown[1] = shown[1].slice(); shown[1][3] ^= 0x01; }
      // فك التشفير للمقارنة
      var dec = [], pv = iv.slice();
      shown.forEach(function (c) {
        var d = CR.xor(CR.aesDecryptBlock(k, c), pv);
        dec.push(d); pv = c;
      });

      var cs = Math.min(46, (w - 80) / 3), x0 = 34, y0 = 60;
      var rows = [
        { t: api.t('النص', 'Plain'), blocks: [] },
        { t: api.t('الشفرة', 'Cipher'), blocks: ct },
        { t: api.t('الفك بعد القلب', 'Decrypt after flip'), blocks: dec }
      ];
      for (i = 0; i < plain.length; i += 16) rows[0].blocks.push(plain.slice(i, i + 16));
      rows.forEach(function (row, ri) {
        CU.label(ctx, row.t, x0 - 2, y0 + ri * 66 - 8, '#93a6c0', { size: 10 });
        row.blocks.forEach(function (b, bi) {
          var changed = flip >= 0 && ri === 2 && (bi === 1 || bi === 2);
          CU.box(ctx, x0 + bi * cs, y0 + ri * 66, cs - 8, 44, changed ? 'rgba(239,100,114,0.14)' : 'rgba(12,20,33,0.9)', changed ? 'rgba(239,100,114,0.55)' : '#1a2941', 6);
          for (var j = 0; j < 4; j++) {
            CU.label(ctx, b[j].toString(16).toUpperCase().padStart(2, '0'), x0 + bi * cs + 8 + j * 9, y0 + ri * 66 + 18, changed ? '#ef6472' : '#93a6c0', { size: 8.5, mono: true });
          }
          CU.label(ctx, b.slice(4, 10).map(function (x) { return String.fromCharCode(x >= 32 && x < 127 ? x : 46); }).join(''), x0 + bi * cs + 6, y0 + ri * 66 + 34, 'rgba(160,185,215,0.7)', { size: 8.5, mono: true });
        });
      });

      var same = 0;
      for (i = 0; i < ct.length; i++) for (var j = i + 1; j < ct.length; j++) if (CR.hex(ct[i]) === CR.hex(ct[j])) same++;
      mSame.set(String(rows[0].blocks.length - 1));
      mOut.set(String(same));
      var ch = 0;
      if (flip >= 0) for (i = 0; i < 32; i++) if (dec[1][i] !== rows[0].blocks[1][i] || dec[2][i] !== rows[0].blocks[2][i]) ch++;
      mFlip.set(flip >= 0 ? String(ch) : '0');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> CBC بيخفي التكرار بس مش بيمنع التعديل: قلب بت في الشفرة بيقلب بت في النص. عشان كده محتاج مصادقة (HMAC أو GCM) مش بس تشفير.',
      '<b>Takeaway:</b> CBC hides repetition but does not prevent modification: a flipped ciphertext bit flips a plaintext bit. That is why it needs authentication (HMAC or GCM), not just encryption.'));
    api.anim(function () { draw(); });
    draw();
  }
});
