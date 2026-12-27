LAB.define({
  id: 'base64', num: 10, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M6 4h8l4 4v12H6z"/><path d="M14 4v4h4"/><path d="M9 13h6M9 16h4"/></svg>',
  title: { ar: 'Base64 ترميز مش تشفير', en: 'Base64 is encoding, not encryption' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'بيحوّل أي بايتات لحروف قابلة للنقل. مفيش مفتاح، مفيش سرّية — أي حد عنده النص بيقراه.', en: 'It turns any bytes into transport-safe characters. No key, no secrecy: anyone holding the text reads it.' },
  fact: {
    ar: 'Base64 بياخد كل 3 بايت (24 بت) ويقسّمها 4 مجموعات من 6 بت، وكل مجموعة بتتحول لحرف من 64 حرفًا. الحجم بيكبر 33% (كل 3 بايت → 4 حروف)، والحشو = بعلامة = في الآخر. القيمة كلها إنه يعدّي في أنظمة نصية (بريد، JSON، روابط) بدون ما البايتات تتلف. مفيش مفتاح، ومفيش أي إخفاء: فك الترميز عملية مباشرة. الخطأ الشائع إن حد يشوف نص Base64 يفتكره «مشفر» — ومعاه كلمة سر أو توكن في نص واضح.',
    en: 'Base64 takes every 3 bytes (24 bits), splits them into four 6-bit groups and maps each to one of 64 characters. Size grows by 33% (3 bytes to 4 characters) and padding is the trailing = signs. Its whole value is surviving text-only channels (email, JSON, URLs) without corrupting bytes. There is no key and no hiding: decoding is direct. The common mistake is treating Base64 text as “encrypted”, when it often carries a password or a token in clear.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب أي نص — وشوف البايتات بتتحول لحروف. اضغط «فك» وشوف إن العملية عكسية بدون أي مفتاح. جرّب نص عربي وشوف الـ 33%.',
    en: '<b>Try this:</b> type anything and watch bytes become characters, press “Decode” to see it reverse with no key at all, and try Arabic text to watch the 33% growth.'
  },
  schematic: false,
  source: { label: 'RFC 4648 — Base16, Base32 and Base64 encodings', url: 'https://www.rfc-editor.org/rfc/rfc4648' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var text = 'PASSWORD=hunter2';
    var decoded = null;

    var mIn = api.metric({ label: { ar: 'بايتات الدخل', en: 'Input bytes' } });
    var mOut = api.metric({ label: { ar: 'حروف الخرج', en: 'Output chars' } });
    var mGrow = api.metric({ label: { ar: 'الزيادة', en: 'Growth' }, unit: '%' });

    api.ui.text(api.panel, { label: { ar: 'النص', en: 'Text' }, value: text, maxLength: 30, oninput: function (v) { text = v; decoded = null; draw(); } });
    CU.action(api.panel, api.t('فك الترميز (بدون مفتاح)', 'Decode (no key)'), function () {
      decoded = CR.fromUtf8(CR.unb64(CR.b64(CR.utf8(text))));
      draw();
    }, 'danger');
    CU.note(api.panel, api.t('<b>الفرق:</b> الترميز بيحافظ على المعلومة بشكل قابل للقراءة لأي حد. التشفير بيخفيها بمفتاح. لو شفت Base64 في تطبيق، اسأل: هو ده سرّ ولا مجرد ترميز؟', '<b>The difference:</b> encoding keeps information readable to anyone; encryption hides it behind a key. When you see Base64 in an app, ask whether it is a secret or just a transport format.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var bytes = CR.utf8(text), b64 = CR.b64(bytes);
      var x0 = 22, y0 = 50;
      CU.label(ctx, api.t('بايتات (hex)', 'Bytes (hex)'), x0, y0 - 8, '#93a6c0', { size: 10.5 });
      CU.hexGrid(ctx, x0, y0, bytes.slice(0, 24), { cw: 24, ch: 18, cols: 12, size: 9.5, color: '#f7b23f' });
      CU.label(ctx, api.t('نفس البايتات كـ Base64', 'The same bytes as Base64'), x0, y0 + 52, '#93a6c0', { size: 10.5 });
      // نعرض الحروف الأربعة لكل 3 بايت مع لون مختلف لكل مجموعة
      var gx = x0;
      for (var i = 0; i < Math.min(b64.length, 32); i++) {
        var grp = Math.floor(i / 4);
        var col = ['#37d6c2', '#9a8cf8', '#5bd97a', '#4aa8e0'][grp % 4];
        CU.box(ctx, gx + i * 18, y0 + 62, 16, 20, col + '18', col + '66', 4);
        CU.label(ctx, b64[i], gx + i * 18 + 8, y0 + 76, col, { align: 'center', size: 10.5, mono: true });
      }
      CU.label(ctx, api.t('كل 3 بايت ← 4 حروف (6 بت لكل حرف)', 'Every 3 bytes → 4 characters (6 bits each)'), x0, y0 + 104, '#6b7f99', { size: 10 });

      if (decoded !== null) {
        CU.label(ctx, api.t('بعد الفك: ', 'Decoded: ') + decoded, x0, h - 24, '#5bd97a', { size: 12, mono: true });
      }

      mIn.set(String(bytes.length));
      mOut.set(String(b64.length));
      mGrow.set(String(Math.round((b64.length / Math.max(1, bytes.length) - 1) * 100)), '%');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> لو حد يقدر يفكها بمجرد إنه شافها، فهي مش تشفير. السرّية بتيجي من مفتاح مش من شكل النص.',
      '<b>Takeaway:</b> If anyone who sees it can reverse it, it is not encryption. Secrecy comes from a key, not from how the text looks.'));
    api.anim(function () { draw(); });
    draw();
  }
});
