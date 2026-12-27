LAB.define({
  id: 'caesar', num: 1, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v4.5l3 2"/></svg>',
  title: { ar: 'شيفرة قيصر: مفتاح من 26 احتمال', en: 'Caesar cipher: a keyspace of 26' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'كل حرف بيتزحزح بعدد ثابت. المفتاح 25 احتمال بس — أي حد يقدر يجربهم كلهم في ثانية.', en: 'Every letter shifts by a fixed amount. The key is one of 25 values, so anyone can try them all in a second.' },
  fact: {
    ar: 'قيصر بيزحزح كل حرف في الأبجدية بعدد ثابت من المواضع (المفتاح). عندك 26 مفتاحًا ممكنًا (منها الصفر)، يعني 25 مفتاحًا فعليًا. الكسر مش محتاج ذكاء: جرّب الـ 25 كلهم وواحد منهم هيبان مفهوم. القوة الحقيقية للتشفير بتيجي من حجم مساحة المفاتيح: 26 مفتاح = صفر أمان، لكن 2^128 مفتاح = مستحيل عمليًا.',
    en: 'Caesar shifts every letter by a fixed number of places (the key). There are 26 possible keys including zero, so 25 real ones. Breaking it needs no cleverness: try all 25 and one of them reads as language. The real strength of a cipher comes from its keyspace: 26 keys is no security, while 2^128 keys is out of reach.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الإزاحة وشوف الحروف بتتغيّر — ثم اضغط «جرّب كل المفاتيح» وشوف النص بيبان لوحده في سطر واحد.',
    en: '<b>Try this:</b> move the shift and watch the letters change, then press “Try all keys” and see the plaintext appear in one line.'
  },
  schematic: true,
  source: { label: 'Caesar cipher — keyspace and frequency analysis (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Caesar_cipher' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var shift = 3;
    var text = 'ATTACK AT DAWN';
    var AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    // تشفير قيصر: نزحزح كل حرف ونترك غير الحروف كما هو
    function enc(s, k) {
      return s.toUpperCase().split('').map(function (ch) {
        var i = AL.indexOf(ch);
        return i < 0 ? ch : AL[(i + k) % 26];
      }).join('');
    }
    // مقياس بسيط لكون النص إنجليزيًا: نسبة الحروف الشائعة ETAOIN
    var FREQ = 'ETAOINSHRDLU';
    function score(s) {
      var n = 0, hit = 0;
      for (var i = 0; i < s.length; i++) {
        if (FREQ.indexOf(s[i]) >= 0) hit++;
        if (/[A-Z]/.test(s[i])) n++;
      }
      return n ? hit / n : 0;
    }

    var mKey = api.metric({ label: { ar: 'المفتاح', en: 'Key' } });
    var mSpace = api.metric({ label: { ar: 'مساحة المفاتيح', en: 'Keyspace' } });
    var mBits = api.metric({ label: { ar: 'مكافئ بالبت', en: 'Bits of security' }, unit: 'bit' });

    api.ui.slider(api.panel, {
      label: { ar: 'الإزاحة (المفتاح)', en: 'Shift (the key)' }, min: 0, max: 25, step: 1, value: shift,
      format: function (v) { return String(v); }, oninput: function (v) { shift = v; draw(); }
    });
    api.ui.text(api.panel, {
      label: { ar: 'الرسالة (حروف إنجليزية)', en: 'Message (English letters)' }, value: text, maxLength: 28,
      oninput: function (v) { text = v || ' '; draw(); }
    });
    var brute = [];
    var btn = CU.action(api.panel, api.t('جرّب كل المفاتيح (25)', 'Try all keys (25)'), function () {
      brute = [];
      for (var k = 0; k < 26; k++) brute.push({ k: k, s: enc(text, k), score: score(enc(text, k)) });
      brute.sort(function (a, b) { return b.score - a.score; });
      draw();
    }, 'danger');
    CU.note(api.panel, api.t('<b>ليه ده بيكسر الشيفرة؟</b> لأن اللي بيفصل النص المفهوم عن غيره حاجة واحدة بس: هل الحروف بتبان زي توزيع اللغة؟ 25 احتمال يعني الكمبيوتر بيخلصهم قبل ما ترمش.', '<b>Why this breaks it:</b> only one thing separates readable text from noise, namely whether the letters look like the language. Twenty-five options is a job a computer finishes before you blink.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ct = enc(text, shift);
      var x0 = 18, y0 = 54;
      var cell = Math.min(34, (w - 40) / 26);
      CU.caption(ctx, w, api.t('الأبجدية الأصلية', 'Plain alphabet'), api.t('كل حرف بيتزحزح ' + shift + ' مواضع', 'every letter moves ' + shift + ' places'));
      // الصف الأول: الأبجدية الأصلية
      for (var i = 0; i < 26; i++) {
        CU.box(ctx, x0 + i * cell, y0, cell - 3, 24, 'rgba(12,20,33,0.9)', '#1a2941', 5);
        CU.label(ctx, AL[i], x0 + i * cell + (cell - 3) / 2, y0 + 16, '#93a6c0', { align: 'center', size: 11, mono: true });
      }
      // الصف الثاني: المزحزح
      var y1 = y0 + 34;
      for (i = 0; i < 26; i++) {
        CU.box(ctx, x0 + i * cell, y1, cell - 3, 24, 'rgba(55,214,194,0.10)', 'rgba(55,214,194,0.4)', 5);
        CU.label(ctx, AL[(i + shift) % 26], x0 + i * cell + (cell - 3) / 2, y1 + 16, '#37d6c2', { align: 'center', size: 11, mono: true });
      }
      CU.arrow(ctx, x0 + cell / 2, y0 + 26, x0 + cell / 2 + shift * cell, y1 - 2, 'rgba(247,178,63,0.7)');

      // الصف الثالث: الرسالة قبل وبعد، حرف بحرف
      var y2 = y1 + 52;
      CU.label(ctx, api.t('الرسالة', 'Message'), x0, y2 - 8, '#6b7f99', { size: 10.5 });
      var shown = Math.min(text.length, 26);
      for (i = 0; i < shown; i++) {
        var ch = text.toUpperCase()[i], ci = AL.indexOf(ch);
        var out = ci < 0 ? ch : AL[(ci + shift) % 26];
        CU.label(ctx, ch, x0 + i * (cell - 2) + (cell - 2) / 2, y2 + 10, ci < 0 ? '#6b7f99' : '#eaf1fa', { align: 'center', size: 11, mono: true });
        CU.label(ctx, out, x0 + i * (cell - 2) + (cell - 2) / 2, y2 + 30, ci < 0 ? '#6b7f99' : '#f7b23f', { align: 'center', size: 11, mono: true });
      }

      // نتائج التجربة الشاملة
      var y3 = y2 + 52;
      if (brute.length) {
        CU.label(ctx, api.t('أفضل 6 نتائج من 26 محاولة:', 'Top 6 of 26 attempts:'), x0, y3, '#93a6c0', { size: 10.5 });
        for (i = 0; i < 6; i++) {
          var b = brute[i];
          var col = i === 0 ? '#5bd97a' : 'rgba(160,185,215,0.85)';
          CU.label(ctx, 'k=' + b.k + '  ' + b.s.slice(0, 22), x0, y3 + 18 + i * 15, col, { size: 11, mono: true });
          CU.label(ctx, Math.round(b.score * 100) + '%', w - 22, y3 + 18 + i * 15, col, { size: 11, align: 'right' });
        }
      } else {
        CU.label(ctx, api.t('اضغط «جرّب كل المفاتيح» تشوف الكسر بيحصل.', 'Press “Try all keys” to watch the break happen.'), x0, y3 + 14, '#6b7f99', { size: 11.5 });
      }

      mKey.set(String(shift));
      mSpace.set(String(26));
      mBits.set(String(Math.log2(26).toFixed(2)), 'bit');
      mBits.tone('#f7b23f');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفتاح من 26 احتمال = صفر أمان. التشفير بيقوّى لما مساحة المفاتيح تكبر لدرجة إن التجربة الشاملة تبقى مستحيلة — مش لما الخوارزمية تبقى «معقدة».',
      '<b>Takeaway:</b> A 26-value key is no security. A cipher gets strong when its keyspace grows past the reach of exhaustive search, not when its steps look complicated.'));
    api.anim(function () { draw(); });
    draw();
  }
});
