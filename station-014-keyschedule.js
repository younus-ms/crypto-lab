LAB.define({
  id: 'key-schedule', num: 14, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="8" r="3.2"/><path d="M10.4 10.4L19 19M16 16l2-2M18.5 18.5l2-2"/></svg>',
  title: { ar: 'توسيع المفتاح: 16 بايت بتولّد 176', en: 'Key schedule: 16 bytes become 176' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'كل جولة ليها مفتاحها. التوسيع بيستخدم SubWord وRotWord وثابت Rcon — ومفيش عشوائية.', en: 'Every round gets its own key, derived with SubWord, RotWord and the Rcon constant: no randomness involved.' },
  fact: {
    ar: 'AES-128 محتاج 11 مفتاح جولة (واحد قبل الجولات وعشرة خلالها) = 176 بايت. التوسيع بيشتغل بكلمات 4 بايت: الكلمة الجديدة = الكلمة اللي قبلها بـ 4 XOR الكلمة اللي قبلها بـ 16، وفي كل 4 كلمات بيتعمل تحويل: RotWord (تدوير بايت)، SubWord (S-box لكل بايت)، وXOR مع ثابت الجولة Rcon (قوى 2 في GF(2⁸)). التصميم ده بيضمن إن كل مفتاح جولة بيعتمد على كل بايتات المفتاح الأصلي، وإن مفيش مفتاحين متساويين.',
    en: 'AES-128 needs 11 round keys (one before the rounds and ten during them), 176 bytes in total. Expansion works in 4-byte words: each new word is the previous word XORed with the word 16 bytes back, and every fourth word goes through RotWord (rotate the bytes), SubWord (S-box on each byte) and XOR with the round constant Rcon (powers of two in GF(2⁸)). The design guarantees every round key depends on every byte of the original key and that no two round keys repeat.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر بايت واحد في المفتاح الأصلي وشوف كل مفاتيح الجولات بتتغيّر. ده اللي بيمنع «مفتاح جزئي» يشتغل في جولة واحدة.',
    en: '<b>Try this:</b> change one byte of the original key and watch every round key change. That is what stops a partial key from working for a single round.'
  },
  schematic: true,
  source: { label: 'FIPS-197 §5.2 — Key expansion', url: 'https://csrc.nist.gov/pubs/fips/197/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');

    var mWords = api.metric({ label: { ar: 'كلمات المفاتيح', en: 'Key words' }, unit: 'w' });
    var mBytes = api.metric({ label: { ar: 'إجمالي البايتات', en: 'Total bytes' } });
    var mDep = api.metric({ label: { ar: 'بايتات المفتاح المؤثرة', en: 'Original bytes used' }, unit: '/ 16' });

    api.ui.text(api.panel, { label: { ar: 'المفتاح (32 hex)', en: 'Key (32 hex)' }, value: CR.hex(key), maxLength: 32, oninput: function (v) { var b = CR.unhex(v); if (b.length === 16) { key = b; draw(); } } });
    CU.note(api.panel, api.t('<b>ثابت Rcon:</b> 01, 02, 04, 08, 10, 20, 40, 80, 1B, 36 — قوى 2 في GF(2⁸) بمعامل 0x11B، مش أعداد عادية. القيمة 1B هي 0x100 مختزلة.', '<b>Rcon:</b> 01, 02, 04, 08, 10, 20, 40, 80, 1B, 36 - powers of two in GF(2⁸) with the 0x11B polynomial, not ordinary integers. The 1B is 0x100 reduced.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ks = CR.aesExpand(key), words = ks.w.length / 4;
      var cell = Math.min(26, (w - 90) / 44);
      var x0 = 30, y0 = 60;
      CU.label(ctx, api.t('مفاتيح الجولات: كل صف = 4 كلمات = مفتاح جولة', 'Round keys: each row is 4 words = one round key'), x0, y0 - 12, '#93a6c0', { size: 10.5 });
      for (var i = 0; i < 176; i++) {
        var r = Math.floor(i / 44), c = i % 44;
        var isFirst = i < 16;
        var isRcon = c % 4 === 0 && i >= 16;
        ctx.fillStyle = isFirst ? 'rgba(55,214,194,0.55)' : (isRcon ? 'rgba(247,178,63,0.5)' : 'rgba(120,150,190,0.28)');
        ctx.fillRect(x0 + c * cell, y0 + r * cell, cell - 1.5, cell - 1.5);
        if (cell > 17) CU.label(ctx, ks.w[i].toString(16).toUpperCase().padStart(2, '0'), x0 + c * cell + cell / 2 - 1, y0 + r * cell + cell / 2 + 2, '#04121a', { align: 'center', size: 7.5, mono: true });
      }
      CU.label(ctx, api.t('الأخضر: المفتاح الأصلي · البرتقالي: أول كلمة في كل جولة (RotWord+SubWord+Rcon)', 'green: original key · amber: first word of each round key (RotWord+SubWord+Rcon)'),
        x0, y0 + 4 * cell + 18, '#6b7f99', { size: 9.5 });

      // كم بايت من المفتاح الأصلي بيأثر على مفتاح الجولة الأخيرة: الكل
      mWords.set(String(words));
      mBytes.set(String(ks.w.length));
      mDep.set('16');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفتاح واحد مش بيتكرر ولا بيتستخدم مرتين. التوسيع بيوزّع أثر كل بايت على كل الجولات، وده جزء من أمان AES زي الـ S-box بالظبط.',
      '<b>Takeaway:</b> One key, never repeated and never reused. Expansion spreads the influence of every byte across all rounds, and that is as much part of AES security as the S-box.'));
    api.anim(function () { draw(); });
    draw();
  }
});
