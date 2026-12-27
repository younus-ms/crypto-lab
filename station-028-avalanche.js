LAB.define({
  id: 'avalanche', num: 28, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 4v6M12 14v6M4 12h6M14 12h6M6.5 6.5l3 3M14.5 14.5l3 3M17.5 6.5l-3 3M9.5 14.5l-3 3"/></svg>',
  title: { ar: 'تأثير الانهيار: بت واحد يغيّر النص كله', en: 'Avalanche: one bit changes everything' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'غيّر بت واحد في الدخل: بعد جولتين نص البلوك بيتغيّر، وبعد عشر جولات كل بت بيبقى 50% محتمل.', en: 'Flip one input bit: after two rounds half the block changes, and after ten every bit is a coin flip.' },
  fact: {
    ar: 'معيار «الانهيار» في التشفير: تغيير بت واحد في الدخل لازم يغيّر كل بت في الخرج باحتمال 50% (يعني نص البلوك في المتوسط). المحطة بتقيس ده فعليًا: بتشفّر بلوك، تغيّر بت واحد، تعدّ البتات اللي اتغيّرت، وتكرر على عينات كتير. النتيجة عند AES بعشر جولات قريبة جدًا من 64 بت من 128، والانحراف بيبقى صغير جدًا — ده مؤشر على إن الخلط كامل.',
    en: 'The avalanche criterion: flipping one input bit should change every output bit with probability 50%, so half the block on average. This station measures it for real: encrypt a block, flip one bit, count the changed bits, and repeat over many samples. AES with ten rounds lands very close to 64 of 128 bits with a tiny deviation, which is the signature of complete mixing.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار «جولة واحدة» وشوف النسبة بعيدة عن 50%، بعدين «عشر جولات» وشوفها بتقرب. النسبة والانحراف بيقيسوا جودة الخلط.',
    en: '<b>Try this:</b> pick one round and see the ratio far from 50%, then ten rounds and watch it converge. The ratio and its deviation measure how good the mixing is.'
  },
  schematic: false,
  source: { label: 'FIPS-197; avalanche criterion (Feistel 1973)', url: 'https://csrc.nist.gov/pubs/fips/197/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var rounds = 10, samples = 200;

    var mAvg = api.metric({ label: { ar: 'متوسط البتات المتغيّرة', en: 'Average bits changed' }, unit: '/ 128' });
    var mPct = api.metric({ label: { ar: 'النسبة', en: 'Ratio' }, unit: '%' });
    var mDev = api.metric({ label: { ar: 'الانحراف', en: 'Deviation' }, unit: 'bit' });

    api.ui.slider(api.panel, {
      label: { ar: 'عدد الجولات', en: 'Rounds' }, min: 1, max: 10, step: 1, value: 10,
      format: function (v) { return String(v); }, oninput: function (v) { rounds = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد العينات', en: 'Samples' }, min: 20, max: 500, step: 20, value: 200,
      format: function (v) { return String(v); }, oninput: function (v) { samples = v; draw(); }
    });

    // AES بعدد جولات متغيّر: نعيد استخدام توسيع المفتاح ونوقف بعد r جولة
    function aesRounds(key, block, r) {
      var ks = CR.aesExpand(key), s = block.slice(0, 16);
      for (var i = 0; i < 16; i++) s[i] ^= ks.w[i];
      for (var q = 1; q <= r; q++) {
        for (i = 0; i < 16; i++) s[i] = CR.SBOX[s[i]];
        var t = s.slice();
        for (var row = 1; row < 4; row++) for (var c = 0; c < 4; c++) s[row + 4 * c] = t[row + 4 * ((c + row) % 4)];
        if (q !== r) {
          for (c = 0; c < 4; c++) {
            var i0 = 4 * c, a0 = s[i0], a1 = s[i0 + 1], a2 = s[i0 + 2], a3 = s[i0 + 3];
            s[i0] = CR.gmul(a0, 2) ^ CR.gmul(a1, 3) ^ a2 ^ a3;
            s[i0 + 1] = a0 ^ CR.gmul(a1, 2) ^ CR.gmul(a2, 3) ^ a3;
            s[i0 + 2] = a0 ^ a1 ^ CR.gmul(a2, 2) ^ CR.gmul(a3, 3);
            s[i0 + 3] = CR.gmul(a0, 3) ^ a1 ^ a2 ^ CR.gmul(a3, 2);
          }
        }
        for (i = 0; i < 16; i++) s[i] ^= ks.w[q * 16 + i];
      }
      return s;
    }
    function popcount(b) {
      var n = 0;
      for (var i = 0; i < b.length; i++) { var v = b[i]; while (v) { n += v & 1; v >>= 1; } }
      return n;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var key = CR.unhex('000102030405060708090a0b0c0d0e0f');
      var totals = 0, list = [];
      for (var i = 0; i < samples; i++) {
        var b = CR.rand(16), b2 = b.slice(), bitpos = i % 128;
        b2[bitpos >> 3] ^= (1 << (bitpos & 7));
        var d = popcount(CR.xor(aesRounds(key, b, rounds), aesRounds(key, b2, rounds)));
        totals += d; list.push(d);
      }
      var avg = totals / samples;
      var dev = Math.sqrt(list.reduce(function (s, x) { return s + (x - avg) * (x - avg); }, 0) / samples);

      // هيستوجرام عدد البتات المتغيّرة
      var x0 = 30, y0 = 60, gw = w - 60, gh = h * 0.42;
      var bins = new Array(17).fill(0);
      list.forEach(function (d) { bins[Math.min(16, Math.floor(d / 8))]++; });
      var maxBin = Math.max.apply(null, bins);
      bins.forEach(function (v, k) {
        var bw = gw / 17;
        CU.bar(ctx, x0 + k * bw + 1, y0 + gh - (v / maxBin) * gh, bw - 4, (v / maxBin) * gh, 1, k === 8 ? '#5bd97a' : '#37d6c2', 'rgba(120,150,190,0.08)');
        if (k % 2 === 0) CU.label(ctx, String(k * 8), x0 + k * bw + bw / 2, y0 + gh + 12, '#6b7f99', { align: 'center', size: 8.5 });
      });
      CU.label(ctx, api.t('عدد البتات المتغيّرة من 128 (كل عمود = 8 بتات)', 'bits changed out of 128 (each column = 8 bits)'), x0, y0 - 10, '#93a6c0', { size: 10.5 });
      ctx.strokeStyle = 'rgba(93,217,122,0.7)'; ctx.setLineDash([4, 4]);
      var idealX = x0 + (64 / 128) * gw;
      ctx.beginPath(); ctx.moveTo(idealX, y0); ctx.lineTo(idealX, y0 + gh); ctx.stroke(); ctx.setLineDash([]);
      CU.label(ctx, '64', idealX + 6, y0 + 12, '#5bd97a', { size: 9.5, mono: true });

      mAvg.set(avg.toFixed(1));
      mPct.set((avg / 128 * 100).toFixed(1), '%');
      mDev.set(dev.toFixed(1));
      mPct.tone(Math.abs(avg - 64) < 4 ? '#5bd97a' : '#f7b23f');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الانهيار هو الدليل التجريبي على إن الخلط كامل. لو النسبة بعيدة عن 50%، الخوارزمية بتسرّب علاقات بين الدخل والخرج — وده بالظبط اللي بيكسره التحليل التفاضلي.',
      '<b>Takeaway:</b> Avalanche is the experimental evidence of complete mixing. A ratio far from 50% means the cipher leaks relations between input and output, which is exactly what differential analysis exploits.'));
    api.anim(function () { draw(); });
    draw();
  }
});
