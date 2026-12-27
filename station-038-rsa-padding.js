LAB.define({
  id: 'rsa-padding', num: 38, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="18" height="8" rx="1.5"/><path d="M7 8v8M11 8v8"/></svg>',
  title: { ar: 'حشو RSA: ليه الرسالة نفسها لازم تطلع مختلفة', en: 'RSA padding: why the same message must encrypt differently' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'RSA الخام حتمي: نفس الرسالة = نفس الشفرة. الحشو العشوائي بيكسر ده ويضيف بنية بتمنع التعديل.', en: 'Raw RSA is deterministic: same message, same ciphertext. Random padding breaks that and adds structure that blocks edits.' },
  fact: {
    ar: 'RSA الخام دالة حتمية: لو شفّرت «hi» مرتين بنفس المفتاح، تطلع نفس الشفرة بالظبط. ده معناه إن أي حد يقدر يعمل قاموس: يشفّر كل الاحتمالات ويقارن. الحشو بيمنع ده: PKCS#1 v1.5 بيحط البلوك كده 00 02 ‖ بايتات عشوائية غير صفرية ‖ 00 ‖ الرسالة، فكل تشفير بيطلع مختلف. OAEP بياخد خطوة أبعد: يخلط الرسالة ببذرة عشوائية عبر MGF1 في بلوك كامل، ويثبت إن الفك بدون الحشو الصحيح بيفشل — وده اللي بيقفل هجوم Bleichenbacher اللي بيستخدم فروق أخطاء الفك.',
    en: 'Raw RSA is a deterministic function: encrypt “hi” twice under the same key and you get the identical ciphertext. That lets anyone build a dictionary: encrypt every guess and compare. Padding stops it. PKCS#1 v1.5 builds the block as 00 02 ‖ non-zero random bytes ‖ 00 ‖ message, so every encryption differs. OAEP goes further: it mixes the message with a random seed through MGF1 over the whole block and makes decryption fail unless the padding is exactly right, which is what closes Bleichenbacher’s attack, driven by differences in decryption errors.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شفّر «hi» مرتين بدون حشو: نفس الشفرة. شفّرها مرتين بحشو v1.5: شفرتين مختلفتين، وفكهم بيرجّع «hi» في الحالتين.',
    en: '<b>Try this:</b> encrypt “hi” twice with no padding: identical ciphertext. Encrypt twice with v1.5 padding: two different ciphertexts, both decrypting back to “hi”.'
  },
  schematic: false,
  source: { label: 'RFC 8017 §7.1 (OAEP), §7.2 (PKCS#1 v1.5); Bleichenbacher (1998)', url: 'https://www.rfc-editor.org/rfc/rfc8017' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var K = CR.rsaKeygen(64, 65537n);         // n بحجم 128 بت = 16 بايت
    var k = Math.ceil(K.n.toString(2).length / 8);
    var msg = 'hi';

    var mSame = api.metric({ label: { ar: 'بدون حشو: متطابقة؟', en: 'No padding: identical?' } });
    var mDiff = api.metric({ label: { ar: 'مع v1.5: مختلفة؟', en: 'With v1.5: different?' } });
    var mBack = api.metric({ label: { ar: 'الفك', en: 'Decrypt' } });

    api.ui.text(api.panel, { label: { ar: 'الرسالة (حرفان)', en: 'Message (two letters)' }, value: msg, maxLength: Math.max(1, k - 11), oninput: function (v) { msg = v || 'hi'; draw(); } });
    CU.note(api.panel, api.t(
      '<b>ملاحظة:</b> المفتاح هنا 128 بت عشان البلوك يبان كامل (16 بايت). OAEP محتاج مفتاح أكبر بكتير (بذرة + هاشين) — الشرح فوق، والتطبيق العملي في أي مكتبة معتمدة.',
      '<b>Note:</b> the key here is 128 bits so the whole 16-byte block stays visible. OAEP needs a much larger key (a seed plus two hashes), so it is described above rather than drawn; real code uses a vetted library.'));

    function rawCipher(text) {
      var b = CR.utf8(text);
      var m = CR.bytesToBig(b);
      return CR.rsaRaw(m, K.e, K.n);
    }
    function padCipher(text) {
      var b = CR.utf8(text);
      var em = CR.pkcs1Pad(b, k);
      if (!em) return null;
      return CR.rsaRaw(CR.bytesToBig(em), K.e, K.n);
    }
    function padDecrypt(c) {
      var em = CR.bigToBytes(CR.rsaRaw(c, K.d, K.n), k);
      if (em[0] !== 0 || em[1] !== 2) return null;
      var i = 2;
      while (i < em.length && em[i] !== 0) i++;
      if (i >= em.length) return null;
      return CR.fromUtf8(em.slice(i + 1));
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var c1 = rawCipher(msg), c2 = rawCipher(msg);
      var p1 = padCipher(msg), p2 = padCipher(msg);
      var back = p1 ? padDecrypt(p1) : null;
      var x0 = 26, y = 34;

      CU.label(ctx, api.t('بدون حشو (حتمي)', 'no padding (deterministic)'), x0, y, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + c1.toString(16) + '\u202C', x0, y + 18, '#ef6472', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + c2.toString(16) + '\u202C', x0, y + 36, '#ef6472', { size: 10.5, mono: true });
      CU.label(ctx, api.t('نفس المدخل → نفس المخرج، دايمًا', 'same input → same output, always'), x0 + 260, y + 27, '#6b7f99', { size: 9.5 });

      y += 62;
      CU.label(ctx, api.t('بحشو PKCS#1 v1.5 (عشوائي)', 'with PKCS#1 v1.5 padding (random)'), x0, y, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + (p1 ? p1.toString(16) : '—') + '\u202C', x0, y + 18, '#37d6c2', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + (p2 ? p2.toString(16) : '—') + '\u202C', x0, y + 36, '#37d6c2', { size: 10.5, mono: true });
      CU.label(ctx, api.t('نفس المدخل → مخرجين مختلفين', 'same input → two different outputs'), x0 + 260, y + 27, '#6b7f99', { size: 9.5 });

      // بنية البلوك: 00 02 ‖ عشوائي ‖ 00 ‖ الرسالة
      y += 62;
      var em = p1 ? CR.bigToBytes(p1, k) : null;
      if (em) {
        CU.label(ctx, api.t('شكل البلوك قبل التشفير', 'the block before encryption'), x0, y, '#93a6c0', { size: 10.5 });
        var cw = Math.min(26, (w - 70) / k);
        CU.hexGrid(ctx, x0, y + 10, em, { cw: cw, ch: 20, cols: k, size: 9, color: '#93a6c0', changed: em.map(function (v, i) { return i >= 2 && i < k - msg.length - 1 ? i : -1; }).filter(function (i) { return i >= 0; }), changeColor: '#f7b23f' });
        CU.label(ctx, api.t('00 02 = البداية  ·  البرتقالي = عشوائي  ·  00 = فاصل  ·  الأزرق = الرسالة', '00 02 = header  ·  amber = random  ·  00 = separator  ·  blue = message'), x0, y + 42, '#6b7f99', { size: 9.5 });
        y += 52;
      }
      CU.box(ctx, x0, y, Math.min(400, w - 60), 28, '#5bd97a18', '#5bd97a55', 7);
      CU.label(ctx, api.t('الفك رجّع: ' + (back == null ? 'فشل' : '"' + back + '"'), 'decryption returned: ' + (back == null ? 'failed' : '"' + back + '"')), x0 + 14, y + 19, back ? '#5bd97a' : '#ef6472', { size: 11 });

      mSame.set(c1 === c2 ? api.t('متطابقة', 'identical') : api.t('مختلفة', 'different'));
      mSame.tone(c1 === c2 ? '#ef6472' : '#5bd97a');
      mDiff.set(p1 !== p2 ? api.t('مختلفة', 'different') : api.t('متطابقة', 'identical'));
      mDiff.tone(p1 !== p2 ? '#5bd97a' : '#ef6472');
      mBack.set(back === msg ? api.t('سليمة', 'intact') : api.t('فشل', 'failed'));
      mBack.tone(back === msg ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RSA بدون حشو بيسرّب بالقاموس وبيتعدّل بالضرب. الحشو العشوائي مش تجميل — هو اللي بيحوّل RSA من عملية حسابية لخطة تشفير.',
      '<b>Takeaway:</b> unpadded RSA leaks to a dictionary and bends to multiplication. Random padding is not decoration: it is what turns RSA from arithmetic into an encryption scheme.'));
    api.anim(function () { draw(); });
    draw();
  }
});
