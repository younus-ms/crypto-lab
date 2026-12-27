LAB.define({
  id: 'speed', num: 30, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 20a8 8 0 1 1 8-8"/><path d="M12 12l4-3"/><path d="M4 20h16"/></svg>',
  title: { ar: 'السرعة الحقيقية: AES-GCM مقابل ChaCha20', en: 'Real speed: AES-GCM against ChaCha20' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'قياس فعلي جوه متصفحك على نفس البيانات: مين أسرع عندك، وبكام ميجابايت في الثانية.', en: 'A real measurement in your browser on the same data: which is faster here, and at how many megabytes per second.' },
  fact: {
    ar: 'AES-GCM في المتصفحات الحديثة بيستخدم تعليمات AES-NI في المعالج، فبيقارب سرعة الذاكرة. ChaCha20 بيستخدم جمع/إزاحة/تدوير بس، فبيبقى أسرع على الأجهزة اللي مفيهاش تعليمات AES (موبايلات قديمة، معالجات مصغّرة). القياس هنا حقيقي: الكود بيشفّر نفس البيانات بالاتنين ويقيس الزمن. الأرقام بتختلف حسب جهازك — وده الدرس: اختيار الخوارزمية بيعتمد على العتاد، مش على «مين أقوى» فقط.',
    en: 'In modern browsers AES-GCM uses the CPU’s AES-NI instructions and runs near memory speed. ChaCha20 needs only add, XOR and rotate, so it wins on hardware without AES instructions (older phones, small CPUs). The measurement here is real: the code encrypts the same data with both and times it. The numbers depend on your machine, and that is the lesson: the choice depends on the hardware, not only on which cipher is “stronger”.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «قِس» كذا مرة. شوف الفرق بين القراءات — القياس نفسه فيه ضوضاء، وده جزء من الحقيقة.',
    en: '<b>Try this:</b> press “Measure” a few times and watch the spread between runs: measurement itself is noisy, and that is part of the truth.'
  },
  schematic: false,
  source: { label: 'RFC 8439 (ChaCha20-Poly1305) and NIST SP 800-38D (GCM)', url: 'https://www.rfc-editor.org/rfc/rfc8439' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var sizeKB = 256;
    var result = null;

    var mAes = api.metric({ label: { ar: 'AES-GCM', en: 'AES-GCM' }, unit: 'MB/s' });
    var mCha = api.metric({ label: { ar: 'ChaCha20', en: 'ChaCha20' }, unit: 'MB/s' });
    var mRatio = api.metric({ label: { ar: 'النسبة', en: 'Ratio' } });

    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Data size' }, min: 32, max: 1024, step: 32, value: sizeKB,
      format: function (v) { return v + ' KB'; }, oninput: function (v) { sizeKB = v; result = null; draw(); }
    });
    CU.action(api.panel, api.t('قِس الآن', 'Measure now'), function () {
      var data = CR.rand(sizeKB * 1024);
      var key = CR.rand(32), iv = CR.rand(12), nonce = CR.rand(12);
      // تسخين
      CR.gcmEncrypt(key.slice(0, 16), iv, data.slice(0, 4096), []);
      CR.chacha20(key, nonce, data.slice(0, 4096), 0);
      var t0 = performance.now();
      CR.gcmEncrypt(key.slice(0, 16), iv, data, []);
      var t1 = performance.now();
      CR.chacha20(key, nonce, data, 0);
      var t2 = performance.now();
      var mb = data.length / (1024 * 1024);
      result = { aes: mb / ((t1 - t0) / 1000), cha: mb / ((t2 - t1) / 1000), aesMs: t1 - t0, chaMs: t2 - t1 };
      draw();
    });
    CU.note(api.panel, api.t('<b>ملاحظة:</b> القياس بيشمل كود الجافاسكريبت بتاعنا، مش مكتبة محسّنة بـ WebAssembly. الأرقام نسبية للمقارنة بين الاتنين على نفس الجهاز.', '<b>Note:</b> this measures our own JavaScript, not a WebAssembly-optimised library. The numbers are for comparing the two on the same machine.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 30, y0 = 60, gw = w - 120;
      CU.label(ctx, api.t('ميجابايت في الثانية (أعلى = أسرع)', 'megabytes per second (higher is faster)'), x0, y0 - 14, '#93a6c0', { size: 10.5 });
      if (!result) {
        CU.label(ctx, api.t('اضغط «قِس الآن» عشان تاخد أرقام من جهازك.', 'Press “Measure now” to get numbers from your machine.'), x0, y0 + 30, '#6b7f99', { size: 11.5 });
      } else {
        var max = Math.max(result.aes, result.cha);
        var rows = [{ t: 'AES-GCM', v: result.aes, c: '#37d6c2' }, { t: 'ChaCha20', v: result.cha, c: '#9a8cf8' }];
        rows.forEach(function (r, i) {
          var y = y0 + i * 46;
          CU.label(ctx, r.t, x0, y + 14, '#93a6c0', { size: 11 });
          CU.bar(ctx, x0 + 90, y, gw, 18, r.v / max, r.c, 'rgba(120,150,190,0.12)');
          CU.label(ctx, r.v.toFixed(1) + ' MB/s', w - 26, y + 14, r.c, { size: 11, align: 'right', mono: true });
        });
        CU.label(ctx, api.t('الزمن: AES ', 'time: AES ') + result.aesMs.toFixed(1) + ' ms · ChaCha ' + result.chaMs.toFixed(1) + ' ms', x0, y0 + 120, '#6b7f99', { size: 10.5, mono: true });
        mAes.set(result.aes.toFixed(1));
        mCha.set(result.cha.toFixed(1));
        mRatio.set((result.cha / result.aes).toFixed(2) + '×');
      }
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الخوارزمية الأسرع بتعتمد على العتاد. AES-GCM ممتاز لو فيه تعليمات AES، وChaCha20 هو الاختيار على الأجهزة اللي مفيهاش. الاتنين آمنين — الاختيار هندسي.',
      '<b>Takeaway:</b> The faster cipher depends on the hardware. AES-GCM is excellent where AES instructions exist, and ChaCha20 is the choice where they do not. Both are secure; the choice is engineering.'));
    api.anim(function () { draw(); });
    draw();
  }
});
