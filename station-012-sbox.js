LAB.define({
  id: 'sbox', num: 12, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3.5" y="3.5" width="17" height="17" rx="2"/><path d="M9 3.5v17M15 3.5v17M3.5 9h17M3.5 15h17"/></svg>',
  title: { ar: 'جدول S-box: مقلوب في GF(2⁸) + تحويل أفيني', en: 'The S-box: an inverse in GF(2⁸) plus an affine map' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: '256 قيمة غير خطية. مبنية من مقلوب الضرب في الحقل ثم تحويل بتات ثابت — مش أرقام عشوائية.', en: '256 non-linear values, built from the field inverse followed by a fixed bit transform: not random numbers.' },
  fact: {
    ar: 'الـ S-box هو مصدر اللاخطية في AES. بيتحسب خطوتين: (1) لكل بايت a، احسب مقلوبه الضربي في GF(2⁸) بنفس معامل AES (0x11B)، والمقلوب ده a^254 لأن a^255 = 1؛ (2) طبّق تحويلًا أفينيًا على البتات: كل بت خرج = XOR لخمس بتات من المقلوب (هو واللي قبله بأربع وخمس وست وسبع مواضع) مع بت ثابت. الخطوة التانية بتكسر البنية الجبرية البسيطة للمقلوب وتمنع الهجمات الجبرية المباشرة. المحطة بتحسب الجدول أمامك من المعادلة، مش من قائمة محفوظة.',
    en: 'The S-box is where AES gets its non-linearity. It is computed in two steps: for each byte a take its multiplicative inverse in GF(2⁸) with the AES polynomial (0x11B), which equals a^254 because a^255 = 1; then apply a fixed affine transform to the bits, each output bit being the XOR of five bits of the inverse plus a constant. The affine step breaks the simple algebraic structure of the inverse and blocks direct algebraic attacks. This station computes the table in front of you from the equations, not from a stored list.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك البايت وشوف المقلوب ثم الناتج. ثم غيّر بت واحد في الدخل — الناتج بيتغيّر في 4 بتات تقريبًا، وده اللي بيمنع العلاقات الخطية.',
    en: '<b>Try this:</b> move the byte and watch the inverse then the output. Then flip a single input bit: about four output bits change, which is what prevents linear relations.'
  },
  schematic: false,
  source: { label: 'FIPS-197 §5.1.1 — SubBytes and the S-box construction', url: 'https://csrc.nist.gov/pubs/fips/197/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var val = 0x53;

    var mInv = api.metric({ label: { ar: 'المقلوب في GF(2⁸)', en: 'Inverse in GF(2⁸)' } });
    var mOut = api.metric({ label: { ar: 'ناتج S-box', en: 'S-box output' } });
    var mBits = api.metric({ label: { ar: 'بتات متغيّرة', en: 'Bits changed' }, unit: '/ 8' });

    api.ui.slider(api.panel, {
      label: { ar: 'البايت الداخل', en: 'Input byte' }, min: 0, max: 255, step: 1, value: val,
      format: function (v) { return '0x' + v.toString(16).toUpperCase().padStart(2, '0') + '  (' + v + ')'; },
      oninput: function (v) { val = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>ليه التحويل الأفيني؟</b> المقلوب وحده له بنية جبرية بسيطة (a·b = 1)، والتحويل الأفيني بيخلط البتات فيكسرها. النتيجة: أقرب تقريب خطي للـ S-box بعيد جدًا، وده اللي بيقيسه معيار «الفرق الأدنى» في تصميم AES.', '<b>Why the affine step?</b> The inverse alone has simple algebraic structure (a·b = 1); the affine map mixes the bits and breaks it. The result is that the best linear approximation of the S-box is far away, which is what AES design measures as its non-linearity.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var inv = CR.ginv(val), out = CR.SBOX[val];
      var x0 = 24, y0 = 56;
      // ثلاثة صناديق: الدخل، المقلوب، الخرج
      var boxes = [
        { t: api.t('الدخل a', 'Input a'), v: val, c: '#eaf1fa' },
        { t: api.t('a⁻¹ في GF(2⁸)', 'a⁻¹ in GF(2⁸)'), v: inv, c: '#9a8cf8' },
        { t: 'S-box(a)', v: out, c: '#37d6c2' }
      ];
      boxes.forEach(function (b, i) {
        var x = x0 + i * 118;
        CU.box(ctx, x, y0, 104, 66, 'rgba(12,20,33,0.9)', b.c + '66', 10);
        CU.label(ctx, b.t, x + 52, y0 + 18, '#6b7f99', { align: 'center', size: 9.5 });
        CU.label(ctx, '0x' + b.v.toString(16).toUpperCase().padStart(2, '0'), x + 52, y0 + 46, b.c, { align: 'center', size: 20, mono: true });
        if (i < 2) CU.arrow(ctx, x + 106, y0 + 33, x + 116, y0 + 33, 'rgba(120,160,200,0.5)');
      });

      // بتات الدخل والمقلوب والخرج
      var by = y0 + 96;
      CU.label(ctx, api.t('بتات الدخل', 'input bits'), x0, by - 6, '#6b7f99', { size: 9.5 });
      CU.bitRow(ctx, x0, by, [val], { s: 14, perRow: 8, onColor: '#eaf1fa' });
      CU.label(ctx, api.t('بتات المقلوب', 'inverse bits'), x0, by + 28, '#6b7f99', { size: 9.5 });
      CU.bitRow(ctx, x0, by + 34, [inv], { s: 14, perRow: 8, onColor: '#9a8cf8' });
      CU.label(ctx, api.t('بتات الخرج', 'output bits'), x0, by + 62, '#6b7f99', { size: 9.5 });
      CU.bitRow(ctx, x0, by + 68, [out], { s: 14, perRow: 8, onColor: '#37d6c2' });

      // جدول S-box مصغّر مع تحديد القيمة الحالية
      var gx = w - 300, gy = y0, cell = Math.min(11, (w * 0.28) / 16);
      if (gx > x0 + 300) {
        CU.label(ctx, api.t('جدول S-box (16×16)', 'S-box table (16×16)'), gx, gy - 10, '#93a6c0', { size: 10 });
        for (var i = 0; i < 256; i++) {
          var r = Math.floor(i / 16), c = i % 16;
          var hi = i === val;
          ctx.fillStyle = hi ? '#f7b23f' : 'rgba(120,150,190,0.16)';
          ctx.fillRect(gx + c * cell, gy + r * cell, cell - 1, cell - 1);
          if (hi) { ctx.strokeStyle = '#f7b23f'; ctx.strokeRect(gx + c * cell - 1, gy + r * cell - 1, cell + 1, cell + 1); }
        }
        CU.label(ctx, api.t('كل خانة = بايت خرج (باهت عشان الكثافة)', 'each cell = an output byte (dimmed for density)'), gx, gy + 16 * cell + 14, '#6b7f99', { size: 9.5 });
      }

      var diff = 0, x2 = val ^ 1;
      for (var b2 = 0; b2 < 8; b2++) if (((out ^ CR.SBOX[x2]) >> b2 & 1)) diff++;
      mInv.set('0x' + inv.toString(16).toUpperCase().padStart(2, '0'));
      mOut.set('0x' + out.toString(16).toUpperCase().padStart(2, '0'));
      mBits.set(String(diff));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> اللاخطية مش غموض: جدول محسوب من معادلة معروفة، ومصمّم بحيث أفضل تقريب خطي ليه بعيد. ده اللي بيمنع التحليل الخطي والتفاضلي.',
      '<b>Takeaway:</b> Non-linearity is not obscurity: the table is computed from a public equation and designed so its best linear approximation is far away. That is what blocks linear and differential cryptanalysis.'));
    api.anim(function () { draw(); });
    draw();
  }
});
