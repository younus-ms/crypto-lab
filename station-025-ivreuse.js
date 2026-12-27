LAB.define({
  id: 'iv-reuse', num: 25, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h12M4 8l3-3M4 8l3 3"/><path d="M20 16H8M20 16l-3-3M20 16l-3 3"/></svg>',
  title: { ar: 'إعادة استخدام الـ IV: البلوكات بتتكلم', en: 'IV reuse: the blocks start talking' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'نفس الـ IV مع نفس المفتاح = نفس البداية. لو رسالتين بيبدأوا بنفس النص، الشفرة بتوريك ده.', en: 'Same IV and same key means the same beginning. Two messages that start alike show it in their ciphertext.' },
  fact: {
    ar: 'الـ IV في CBC مش سرّ، لكنه لازم يكون مختلف لكل رسالة. لو اتكرر: أول بلوك في الرسالتين بيتشفّر بنفس المدخل (P₁ ⊕ IV)، فلو النصين متساويين في البداية، الشفرة متساوية في البداية — والمهاجم بيعرف إن الرسالتين بيبدأوا بنفس الكلام، ولو عنده نص واحد معروف بيقدر يقرأ التاني. القاعدة العملية: IV عشوائي لكل رسالة (أو عداد)، ومتحفظوش ثابت في الكود.',
    en: 'The CBC IV is not secret, but it must differ per message. If it repeats, the first block of both messages is encrypted from the same input (P₁ ⊕ IV), so equal plaintext prefixes give equal ciphertext prefixes. An attacker learns that two messages start with the same words, and with one known plaintext can read the other. The practical rule: a random IV per message (or a counter), never a constant baked into the code.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «IV ثابت» و«IV عشوائي» وشوف البلوكات الأولى بتتساوى في الحالة الأولى بس.',
    en: '<b>Try this:</b> switch between a fixed IV and a random one and watch the first blocks match only in the fixed case.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38A — IV requirements; TLS 1.3 removes static IVs', url: 'https://csrc.nist.gov/pubs/sp/800/38/a/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var fixedIv = CR.unhex('000102030405060708090a0b0c0d0e0f');
    var random = false;
    var m1 = CR.utf8('LOGIN user=alice OK  ');
    var m2 = CR.utf8('LOGIN user=alice FAIL');

    var mSame = api.metric({ label: { ar: 'بلوكات متساوية', en: 'Matching blocks' } });
    var mLeak = api.metric({ label: { ar: 'المكشوف', en: 'Leak' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'نوع الـ IV', en: 'IV source' }, value: false,
      onLabel: { ar: 'عشوائي', en: 'random' }, offLabel: { ar: 'ثابت', en: 'fixed' },
      onchange: function (v) { random = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>ملاحظة:</b> نفس المشكلة في GCM وأي وضع بيستخدم nonce: التكرار بيكسر الأمان، لكن هناك بيكسر الوسم نفسه (محطة 64).', '<b>Note:</b> the same issue exists in GCM and any mode with a nonce: repetition breaks security, though there it breaks the tag itself (station 64).'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var iv1 = fixedIv.slice();
      var iv2 = random ? CR.rand(16) : fixedIv.slice();
      var c1 = CR.cbcEncrypt(key, iv1, m1), c2 = CR.cbcEncrypt(key, iv2, m2);
      var same = 0;
      for (var i = 0; i < Math.min(c1.length, c2.length); i += 16)
        if (CR.hex(c1.slice(i, i + 16)) === CR.hex(c2.slice(i, i + 16))) same++;

      var x0 = 24, y0 = 56, cw = Math.min(20, (w - 60) / Math.max(c1.length, 16));
      function row(y, label, bytes) {
        CU.label(ctx, label, x0, y - 6, '#6b7f99', { size: 9.5 });
        for (var k = 0; k < bytes.length; k += 16) {
          var eq = false;
          for (var q = 0; q < Math.min(c1.length, c2.length); q += 16)
            if (k === q && CR.hex(bytes.slice(k, k + 16)) === CR.hex((label.indexOf('1') >= 0 ? c2 : c1).slice(k, k + 16))) eq = true;
          CU.hexGrid(ctx, x0 + (k / 16) * 0, y, [], {});
        }
        CU.hexGrid(ctx, x0, y, bytes, { cw: cw, ch: 17, cols: bytes.length, size: 9, color: '#37d6c2' });
      }
      row(y0, api.t('رسالة ١', 'message 1'), c1);
      row(y0 + 44, api.t('رسالة ٢', 'message 2'), c2);
      CU.label(ctx, api.t('النص ١: ', 'text 1: ') + CR.fromUtf8(m1), x0, y0 + 92, '#93a6c0', { size: 10, mono: true });
      CU.label(ctx, api.t('النص ٢: ', 'text 2: ') + CR.fromUtf8(m2), x0, y0 + 110, '#93a6c0', { size: 10, mono: true });
      CU.label(ctx, same ? api.t('البلوكات الأولى متساوية — الرسالتين بيبدأوا بنفس الكلام', 'first blocks match — both messages start the same')
        : api.t('مفيش تطابق — الـ IV مختلف', 'no match — the IVs differ'),
        x0, y0 + 138, same ? '#ef6472' : '#5bd97a', { size: 11 });

      mSame.set(String(same));
      mLeak.set(same ? api.t('مكشوف', 'leaking') : api.t('مخفي', 'hidden'));
      mLeak.tone(same ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الـ IV عشوائي لكل رسالة، مش ثابت. أي «قيمة ابتدائية» بتتكرر بتحوّل التشفير لمقارنة نصوص — والمقارنة دي معلومة.',
      '<b>Takeaway:</b> A fresh random IV per message, never a constant. Any repeated starting value turns encryption into a plaintext comparison, and that comparison is information.'));
    api.anim(function () { draw(); });
    draw();
  }
});
