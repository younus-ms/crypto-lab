LAB.define({
  id: 'ecb', num: 15, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3.5" y="3.5" width="7" height="7"/><rect x="13.5" y="3.5" width="7" height="7"/><rect x="3.5" y="13.5" width="7" height="7"/><rect x="13.5" y="13.5" width="7" height="7"/></svg>',
  title: { ar: 'ECB: نفس البلوك بيدّي نفس الشفرة', en: 'ECB: identical blocks give identical ciphertext' },
  subtitle: { ar: 'أوضاع التشغيل', en: 'Block cipher modes' },
  card: { ar: 'كل بلوك بيتشفّر لوحده. صورة فيها مناطق متكررة بتفضل متكررة بعد التشفير — البيانات نفسها بتتشاف.', en: 'Each block is encrypted alone, so repeated areas of an image stay repeated after encryption: the shape leaks.' },
  fact: {
    ar: 'في ECB كل بلوك 16 بايت بيتشفّر مستقلًا بنفس المفتاح: C = E(P). لو نصين فيهما نفس البلوك، الشفرة فيها نفس البلوك. المشكلة مش نظرية: تشفير صورة نقطية بـ ECB بيسيب شكل الصورة باين، وتشفير سجلات قاعدة بيانات بيسيب نمط التكرار باين (سجلات متساوية = شفرات متساوية). الحل: ربط البلوكات (CBC) أو تحويلها لعدّاد (CTR) أو وضع مصادقة (GCM) — أي حاجة بتخلي نفس البلوك يطلع مختلف كل مرة.',
    en: 'In ECB every 16-byte block is encrypted independently with the same key: C = E(P). If two plaintexts contain the same block, the ciphertexts contain the same block. The problem is practical: ECB-encrypted bitmap images keep their shape, and ECB-encrypted database records leak equality (equal records give equal ciphertext). The fix is chaining (CBC), a counter (CTR) or an authenticated mode (GCM): anything that makes the same block come out different each time.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين ECB و CBC وشوف النمط المتكرر بيختفي. غيّر عدد البلوكات المتكررة وشوفها بتظهر كام مرة في ECB.',
    en: '<b>Try this:</b> switch between ECB and CBC and watch the repeated pattern vanish, then change how many identical blocks there are and count the repeats under ECB.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38A — block cipher modes of operation', url: 'https://csrc.nist.gov/pubs/sp/800/38/a/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.34 });
    var mode = 'ECB';
    var repeats = 6;
    var key = CR.unhex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = CR.unhex('000102030405060708090a0b0c0d0e0f');

    var mBlocks = api.metric({ label: { ar: 'بلوكات متطابقة', en: 'Identical plaintext blocks' } });
    var mDistinct = api.metric({ label: { ar: 'بلوكات شفرة مختلفة', en: 'Distinct ciphertext blocks' } });
    var mLeak = api.metric({ label: { ar: 'التسريب', en: 'Leak' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الوضع', en: 'Mode' }, value: 'ECB',
      options: [{ label: { ar: 'ECB', en: 'ECB' }, value: 'ECB' }, { label: { ar: 'CBC', en: 'CBC' } }].map(function (o) { return { label: o.label, value: o.value || 'CBC' }; }),
      onchange: function (v) { mode = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد البلوكات المتكررة', en: 'Repeated blocks' }, min: 1, max: 12, step: 1, value: repeats,
      format: function (v) { return String(v); }, oninput: function (v) { repeats = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>قاعدة عملية:</b> لو محتاج تسأل «هل ده نفس البلوك؟» وانت شايف الشفرة، الوضع غلط. GCM هو الافتراضي في TLS 1.3 بالظبط لهذا السبب.', '<b>Practical rule:</b> if you can answer “is this the same block?” by looking at the ciphertext, the mode is wrong. GCM is the TLS 1.3 default for exactly this reason.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      // نص مكوّن من بلوك متكرر + بلوك مختلف، ثم تشفير
      var blocks = [];
      for (var i = 0; i < repeats; i++) blocks.push(CR.utf8('BLOCK NUMBER ONE'));  // 16 بايت بالظبط
      blocks.push(CR.utf8('DIFFERENT BYTE!!'));
      var ct = [], prev = iv.slice(), k = CR.aesExpand(key);
      blocks.forEach(function (b) {
        if (mode === 'ECB') ct.push(CR.aesEncryptBlock(k, b));
        else { var x = CR.xor(b, prev); var o = CR.aesEncryptBlock(k, x); ct.push(o); prev = o; }
      });
      var sig = ct.map(function (b) { return CR.hex(b).slice(0, 8); });
      var distinct = {};
      sig.forEach(function (s) { distinct[s] = 1; });

      var cs = Math.min(34, (w - 70) / ct.length), x0 = 30, y0 = 66;
      CU.label(ctx, api.t('النص', 'Plaintext'), x0, y0 - 14, '#93a6c0', { size: 10 });
      blocks.forEach(function (b, i) {
        var same = i < repeats;
        CU.box(ctx, x0 + i * cs, y0, cs - 4, cs - 4, same ? 'rgba(55,214,194,0.16)' : 'rgba(154,140,248,0.16)', same ? 'rgba(55,214,194,0.5)' : 'rgba(154,140,248,0.6)', 5);
        CU.label(ctx, same ? 'P' : 'Q', x0 + i * cs + (cs - 4) / 2, y0 + cs / 2, same ? '#37d6c2' : '#9a8cf8', { align: 'center', size: 11 });
      });
      CU.label(ctx, api.t('الشفرة', 'Ciphertext'), x0, y0 + 52, '#93a6c0', { size: 10 });
      ct.forEach(function (b, i) {
        var same = i < repeats;
        var col = mode === 'ECB' ? (same ? '#ef6472' : '#5bd97a') : '#5bd97a';
        CU.box(ctx, x0 + i * cs, y0 + 60, cs - 4, cs - 4, col + '22', col + '88', 5);
        CU.label(ctx, sig[i].slice(0, 2), x0 + i * cs + (cs - 4) / 2, y0 + 60 + cs / 2, col, { align: 'center', size: 9, mono: true });
      });
      CU.label(ctx, api.t('كل خانة = بلوك 16 بايت (أول بايتين من الشفرة)', 'each cell = a 16-byte block (first two ciphertext bytes)'), x0, y0 + 104, '#6b7f99', { size: 9.5 });

      var rep = mode === 'ECB' ? repeats : 1;
      mBlocks.set(String(repeats));
      mDistinct.set(String(Object.keys(distinct).length));
      mLeak.set(mode === 'ECB' ? api.t('مكشوف', 'leaking') : api.t('مخفي', 'hidden'));
      mLeak.tone(mode === 'ECB' ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير القوي في وضع ضعيف = تسريب. ECB آمن كخوارزمية بلوك، وفاشل كوضع تشغيل لأن التكرار في الدخل بيبان في الخرج.',
      '<b>Takeaway:</b> A strong cipher in a weak mode leaks. ECB is a fine block cipher and a broken mode, because repetition in the input shows up in the output.'));
    api.anim(function () { draw(); });
    draw();
  }
});
