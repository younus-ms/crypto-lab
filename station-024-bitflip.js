LAB.define({
  id: 'bitflip', num: 24, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3v18"/><path d="M8 7l4-4 4 4M8 17l4 4 4-4"/></svg>',
  title: { ar: 'قلب بت في CBC: تعديل النص بدون المفتاح', en: 'CBC bit-flipping: editing plaintext without the key' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'لو الشفرة محتوية على «admin=0»، قلب بت في البلوك اللي قبلها بيحوّلها لـ «admin=1» — والمهاجم مش عارف المفتاح.', en: 'If the ciphertext encodes “admin=0”, flipping a bit in the preceding block turns it into “admin=1” without the key.' },
  fact: {
    ar: 'في CBC: Pᵢ = D(Cᵢ) ⊕ Cᵢ₋₁. لو المهاجم غيّر بايت في Cᵢ₋₁، البلوك Pᵢ بيتغيّر في نفس البت بالظبط، لكن Pᵢ₋₁ بيتلخبط تمامًا. عشان كده الهجوم ناجح لو التطبيق بيهمهش البلوك اللي بيتلخبط (مثلًا بيانات في مكان معروف) ويهمه البلوك اللي بعده (مثلًا علم admin). مش محتاج مفتاح ولا يعرف النص: بيعرف بس موضع البت اللي عايز يغيّره. الحل: مصادقة (MAC/AEAD) — أي تعديل بيبقى مكشوف قبل الفك.',
    en: 'In CBC, Pᵢ = D(Cᵢ) ⊕ Cᵢ₋₁. If the attacker changes a byte in Cᵢ₋₁, block Pᵢ changes in exactly that bit while Pᵢ₋₁ is completely garbled. The attack therefore works when the application tolerates the garbled block (say, a field it ignores) and trusts the next one (say, an admin flag). No key is needed and the plaintext need not be known: only the position of the bit to flip. The fix is authentication (MAC or AEAD), which exposes any edit before decryption.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «اقلب البت» وشوف admin=0 بتبقى admin=1 — مع ملاحظة إن البلوك اللي قبله بقى خربان. جرّب مواضع مختلفة.',
    en: '<b>Try this:</b> press “flip the bit” and watch admin=0 become admin=1, noting the preceding block turning to garbage. Try different positions.'
  },
  schematic: false,
  source: { label: 'CBC bit-flipping attack (Wikipedia) and OWASP guidance on AEAD', url: 'https://en.wikipedia.org/wiki/Padding_oracle_attack#Bit-flipping_attack' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = CR.unhex('000102030405060708090a0b0c0d0e0f');
    var pt = CR.utf8('user=guest;admin=0;balance=100');
    var pos = 17;      // موضع البايت في النص اللي فيه 0 بتاع admin
    var flipped = false;

    var mBefore = api.metric({ label: { ar: 'قبل', en: 'Before' } });
    var mAfter = api.metric({ label: { ar: 'بعد', en: 'After' } });
    var mGarble = api.metric({ label: { ar: 'البلوك اللي اتلخبط', en: 'Garbled block' } });

    api.ui.slider(api.panel, {
      label: { ar: 'بايت في النص هدفه', en: 'Target plaintext byte' }, min: 0, max: pt.length - 1, step: 1, value: pos,
      format: function (v) { return '#' + v + ' = "' + String.fromCharCode(pt[v]) + '"'; }, oninput: function (v) { pos = v; flipped = false; draw(); }
    });
    CU.action(api.panel, api.t('اقلب البت (بدون المفتاح)', 'Flip the bit (no key)'), function () { flipped = !flipped; draw(); }, 'danger');
    CU.note(api.panel, api.t('<b>إزاي المهاجم يعرف الموضع؟</b> غالبًا بيعرف شكل الرسالة (cookie أو JSON معروف)، فبيحسب الفرق بين البلوكات. المحطة بتديك الموضع جاهز عشان تشوف الأثر، لكن في الواقع الموضع نفسه قابل للتخمين.', '<b>How does the attacker know the position?</b> Usually from the message format (a known cookie or JSON), so the block offsets are computable. The station hands you the position so you can see the effect; in practice the position is guessable.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ct = CR.cbcEncrypt(key, iv, pt);
      var targetBlock = Math.floor(pos / 16);
      var tampered = ct.slice();
      if (flipped) {
        if (targetBlock === 0) tampered[0] ^= 0x01;               // نغيّر الـ IV
        else tampered[(targetBlock - 1) * 16 + (pos % 16)] ^= 0x01;
      }
      var dec = CR.cbcDecrypt(key, iv, tampered);
      var txt = dec.map(function (b) { return (b >= 32 && b < 127) ? String.fromCharCode(b) : '·'; }).join('').slice(0, pt.length);

      var x0 = 22, y0 = 56, cw = Math.min(22, (w - 50) / pt.length);
      CU.label(ctx, api.t('النص بعد الفك', 'plaintext after decryption'), x0, y0 - 12, '#93a6c0', { size: 10 });
      for (var i = 0; i < txt.length; i++) {
        var changed = flipped && Math.floor(i / 16) === targetBlock;
        var garbled = flipped && Math.floor(i / 16) === targetBlock - 1;
        var col = changed ? '#ef6472' : (garbled ? '#f7b23f' : '#5bd97a');
        CU.label(ctx, txt[i], x0 + i * cw, y0 + 6, col, { size: 10.5, mono: true });
      }
      CU.label(ctx, api.t('أحمر: البت اللي اتغيّر · برتقالي: بلوك اتلخبط', 'red: the flipped bit · amber: garbled block'), x0, y0 + 34, '#6b7f99', { size: 9.5 });

      // نص الرسالة قبل وبعد
      var before = CR.fromUtf8(pt);
      CU.label(ctx, api.t('قبل: ', 'before: ') + before, x0, y0 + 66, '#93a6c0', { size: 11.5, mono: true });
      CU.label(ctx, api.t('بعد: ', 'after:  ') + txt, x0, y0 + 86, flipped ? '#ef6472' : '#93a6c0', { size: 11.5, mono: true });

      mBefore.set(String.fromCharCode(pt[pos]));
      mAfter.set(txt[pos] || '?');
      mGarble.set(String(targetBlock === 0 ? 0 : 16));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير لوحده ما بيمنعش التعديل. أي بيانات بتتحكم في قرار (علم admin، صلاحية، مبلغ) لازم تكون متصادق عليها — وإلا التعديل بيحصل بدون مفتاح.',
      '<b>Takeaway:</b> Encryption alone does not stop modification. Any data that drives a decision (an admin flag, a permission, an amount) must be authenticated, or it can be edited without the key.'));
    api.anim(function () { draw(); });
    draw();
  }
});
