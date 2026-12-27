LAB.define({
  id: 'lamport', num: 82, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M6 4v16M12 4v16M18 4v16"/><path d="M4 9h16M4 15h16"/></svg>',
  title: { ar: 'توقيع لامبورت: مفتاح بيتحرق بعد توقيعين', en: 'Lamport signature: a key that burns after two signatures' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'مفتاح سرّي = ٢٥٦ زوج من القيم. كل بت في الهاش بيكشف قيمة واحدة. وقّع رسالتين مختلفتين = الزوج مكشوف.', en: 'Secret key = 256 pairs of values. Each hash bit reveals one value. Sign two different messages and the pairs are exposed.' },
  fact: {
    ar: 'توقيع لامبورت (1979) أبسط توقيع مقاوم للكم: المفتاح السرّي ٢٥٦ زوج من القيم العشوائية، والمفتاح العام هاش كل قيمة. عشان توقّع، هاش الرسالة ٢٥٦ بت، ولكل بت تكشف القيمة المقابلة (٠ أو ١). التحقق: هاش القيمة المكشوفة ولازم يساوي المفتاح العام في نفس الموضع. الأمان من الهاش نفسه، فمفيش رياضيات بتتكسر بالكم. الثمن: التوقيع ٢٥٦ × حجم القيمة (٤ كيلو هنا بـ١٦ بايت)، وممنوع توقّع رسالتين بنفس المفتاح — أي بتين مختلفين بيكشفوا الزوج كامل عند الموضع ده. الأنظمة الحقيقية (SPHINCS+ / SLH-DSA في FIPS 205) بتحل ده بشجرة ميركل ومفاتيح مؤقتة، وبنفس فكرة الهاش.',
    en: 'The Lamport signature (1979) is the simplest quantum-resistant signature: the secret key is 256 pairs of random values and the public key is a hash of every value. To sign, hash the message to 256 bits and reveal one value per bit (0 or 1). Verification hashes the revealed value and compares it with the public key at that position. Security comes from the hash alone, so there is no arithmetic for a quantum machine to break. The price: the signature is 256 × the value size (4 KB here with 16-byte values), and signing two messages with the same key is fatal — wherever the bits differ, both values are exposed. Real systems (SPHINCS+ / SLH-DSA in FIPS 205) solve this with a Merkle tree of ephemeral keys, on the same hash idea.'
  },
  tryThis: { ar: '<b>جرّب:</b> وقّع رسالة واحدة — التوقيع سليم. بعدين وقّع رسالة تانية بنفس المفتاح وشوف المواضع المكشوفة باللون الأحمر، وتكلفة التزوير بتنزل من 2²⁵⁶ لـ2^k.', en: '<b>Try this:</b> sign one message and the signature verifies. Then sign a second message with the same key and watch the red exposed positions, with the forgery cost dropping from 2^256 to 2^k.' },
  schematic: false,
  source: { label: 'Lamport (1979) "Constructing Digital Signatures from a One Way Function"; FIPS 205 (SLH-DSA)', url: 'https://www.rfc-editor.org/rfc/rfc8391' },

  init: function (api) {
    var st = api.stage({ ratio: 0.40 });
    var V = 16; // حجم القيمة بالبايت (لامبورت الأصلي بيستخدم 32)
    var MSGS = ['transfer 100 to bob', 'transfer 999 to bob', 'pay invoice 42'];
    var m1 = 0, m2 = -1;
    var sk = [], pk = [];

    var mSig = api.metric({ label: { ar: 'حجم التوقيع', en: 'Signature size' } });
    var mLeak = api.metric({ label: { ar: 'بتات مكشوفة', en: 'Bits exposed' } });
    var mCost = api.metric({ label: { ar: 'تكلفة التزوير', en: 'Forgery cost' } });

    // مفتاح ثابت من مولّد حتمي (عشان الصفحة تعطي نفس المفتاح كل مرة)
    var seed = 12345;
    function rnd() { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; }
    function build() {
      sk = []; pk = [];
      for (var i = 0; i < 256; i++) {
        var pair = [], pub = [];
        for (var b = 0; b < 2; b++) {
          var v = [];
          for (var k = 0; k < V; k++) v.push(Math.floor(rnd() * 256));
          pair.push(v);
          pub.push(CR.sha256(v));
        }
        sk.push(pair); pk.push(pub);
      }
    }
    function bits(msg) {
      var h = CR.sha256(CR.utf8(msg)), out = [];
      for (var i = 0; i < 256; i++) out.push((h[i >> 3] >> (7 - (i & 7))) & 1);
      return out;
    }
    function sign(msg) {
      var bs = bits(msg), sig = [];
      for (var i = 0; i < 256; i++) sig.push(sk[i][bs[i]]);
      return sig;
    }
    function verify(msg, sig) {
      var bs = bits(msg);
      for (var i = 0; i < 256; i++) {
        var h = CR.sha256(sig[i]), want = pk[i][bs[i]];
        for (var k = 0; k < h.length; k++) if (h[k] !== want[k]) return false;
      }
      return true;
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة الأولى', en: 'First message' }, value: '0',
      options: MSGS.map(function (m, i) { return { value: String(i), label: { ar: '#' + (i + 1), en: '#' + (i + 1) } }; }),
      onchange: function (v) { m1 = parseInt(v, 10); draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة التانية (اختياري)', en: 'Second message (optional)' }, value: '-1',
      options: [{ value: '-1', label: { ar: 'مفيش', en: 'none' } }].concat(MSGS.map(function (m, i) { return { value: String(i), label: { ar: '#' + (i + 1), en: '#' + (i + 1) } }; })),
      onchange: function (v) { m2 = parseInt(v, 10); draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'وقّع الرسالة التانية بنفس المفتاح', en: 'Sign the second message with the same key' }, primary: true, onclick: function () { m2 = (m1 + 1) % MSGS.length; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'مفتاح جديد', en: 'New key' }, onclick: function () { seed = (seed * 7919 + 13) >>> 0; build(); m2 = -1; draw(); } });
    CU.note(api.panel, api.t(
      '<b>القاعدة:</b> مفتاح لامبورت للاستخدام مرة واحدة. لو استخدمته مرتين، كل بت مختلف بين الرسالتين بيكشف زوج القيم كامل.',
      '<b>The rule:</b> a Lamport key is for one use. Use it twice and every bit that differs between the two messages exposes a full pair.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      var b1 = bits(MSGS[m1]), b2 = m2 >= 0 ? bits(MSGS[m2]) : null;
      var sig1 = sign(MSGS[m1]);
      var ok1 = verify(MSGS[m1], sig1);
      CU.label(ctx, api.t('الرسالة ١: ', 'message 1: ') + '"' + MSGS[m1] + '"', x, y, '#93a6c0', { size: 10 }); y += 18;
      CU.label(ctx, api.t('التحقق: ', 'verify: ') + (ok1 ? api.t('✓ توقيع صالح', '✓ valid signature') : api.t('✗ فشل', '✗ failed')) + '   ·   256 بت × ' + V + ' بايت = ' + (256 * V / 1024) + ' KB', x + 12, y, ok1 ? '#5bd97a' : '#ef6472', { size: 10 }); y += 20;
      if (b2) {
        var ok2 = verify(MSGS[m2], sign(MSGS[m2]));
        CU.label(ctx, api.t('الرسالة ٢: ', 'message 2: ') + '"' + MSGS[m2] + '"   ' + (ok2 ? api.t('✓ صالح', '✓ valid') : api.t('✗ فشل', '✗ failed')), x, y, '#93a6c0', { size: 10 }); y += 20;
      }
      // شبكة 256 بت: 32 عمود × 8 صفوف
      var cols = 32, cw = Math.min(24, (w - 2 * x - 10) / cols), chh = 14;
      var leaked = 0;
      for (i = 0; i < 256; i++) {
        var cx = x + (i % cols) * cw, cy = y + Math.floor(i / cols) * chh;
        var isLeak = b2 && b1[i] !== b2[i];
        if (isLeak) leaked++;
        ctx.fillStyle = isLeak ? '#ef6472' : (b1[i] ? 'rgba(55,214,194,0.55)' : 'rgba(154,140,248,0.45)');
        ctx.fillRect(cx, cy, cw - 2, chh - 2);
      }
      y += 8 * chh + 14;
      CU.label(ctx, api.t('كل مربع = بت من هاش الرسالة (فيروزي = ١، بنفسجي = ٠). الأحمر = الزوج اتفضح.', 'each cell is a hash bit (teal = 1, violet = 0). Red = the pair is exposed.'), x, y, '#8ea0bb', { size: 9 }); y += 18;
      if (b2) {
        CU.label(ctx, api.t('بعد توقيعين: ' + leaked + ' بت مكشوف، فالتزوير محتاج 2^' + leaked + ' محاولة بدل 2^256.', 'after two signatures: ' + leaked + ' bits exposed, so forgery needs 2^' + leaked + ' tries instead of 2^256.'), x, y, '#ef6472', { size: 10 });
        mLeak.set(String(leaked));
        mCost.set('2^' + leaked);
      } else {
        CU.label(ctx, api.t('بتوقيع واحد: المفتاح سليم، والتزوير 2^256 محاولة.', 'with one signature: the key is intact and forgery costs 2^256.'), x, y, '#5bd97a', { size: 10 });
        mLeak.set('0');
        mCost.set('2^256');
      }
      mSig.set((256 * V / 1024) + ' KB');
    }

    api.setTakeaway(api.t(
      'أمان بلا رياضيات قابلة للكسر: هاش بس. الثمن حجم التوقيع وقاعدة «مرة واحدة». SLH-DSA بيستخدم نفس الفكرة مع شجرة مفاتيح.',
      'Security with no breakable arithmetic: just a hash. The price is signature size and the one-use rule. SLH-DSA uses the same idea with a tree of keys.'));
    build();
    draw();
    api.anim(function () { draw(); });
  }
});
