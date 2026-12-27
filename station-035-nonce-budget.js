LAB.define({
  id: 'nonce-budget', num: 35, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 19V5M4 19h16"/><path d="M8 19V11M12 19V8M16 19V13M20 19V6"/></svg>',
  title: { ar: 'ميزانية الـnonce: متى بتخلص العشوائية؟', en: 'Nonce budget: when randomness runs out' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'nonce عشوائي 96 بت مش أبدي: بعد عدد معيّن من الرسائل احتمال التكرار بيقرب من اليقين.', en: 'A random 96-bit nonce is not forever: past a certain message count, a repeat becomes near certain.' },
  fact: {
    ar: 'GCM بيفترض إن الـnonce فريد لكل رسالة تحت نفس المفتاح. لو بتولّده عشوائيًا (96 بت)، الاحتمال إن اتنين يتصادموا بيزيد مع مربع عدد الرسائل: p ≈ q² / 2⁹⁷ (مسألة عيد الميلاد). NIST SP 800-38D بيحدد سقف 2³² استدعاء لكل مفتاح لو الـnonce عشوائي — وده سقف محافظ. البديل المضمون: nonce بعدّاد (4 بايت ثابتة للسياق + 8 بايت عدّاد) — مفيش تصادم لحد 2⁶⁴ رسالة، بس لازم تخزين العدّاد يبقى آمن ومش بيتكرر بعد إعادة تشغيل.',
    en: 'GCM assumes a unique nonce per message under a key. With a random 96-bit nonce, the chance of a repeat grows with the square of the message count: p ≈ q² / 2⁹⁷, the birthday problem. NIST SP 800-38D sets a ceiling of 2³² invocations per key for random IVs, and that ceiling is conservative. The guaranteed alternative is a counter nonce (4 fixed bytes for context plus an 8-byte counter): no collision before 2⁶⁴ messages, provided the counter is stored safely and never restarts after a reboot.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك عدد الرسائل وشوف الاحتمال بيتغيّر. عند 2³² الاحتمال بيبقى حوالي 2⁻³³ — صغير، لكن الحد موجود عشان العواقب كارثية مش عشان الاحتمال كبير.',
    en: '<b>Try this:</b> move the message count and watch the probability. At 2³² it sits near 2⁻³³: small, yet the ceiling exists because the consequence is catastrophic, not because the odds are high.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38D §8.3 (constraints on the number of invocations)', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var logQ = 32;   // لوغاريتم عدد الرسائل للأساس 2

    var mP = api.metric({ label: { ar: 'احتمال التصادم', en: 'Collision chance' } });
    var mQ = api.metric({ label: { ar: 'عدد الرسائل', en: 'Messages' } });
    var mV = api.metric({ label: { ar: 'الحكم', en: 'Verdict' } });

    api.ui.slider(api.panel, {
      label: { ar: 'عدد الرسائل (2^x)', en: 'Messages (2^x)' }, min: 16, max: 48, step: 1, value: logQ,
      format: function (v) { return '\u202A2^' + v + '\u202C'; },
      oninput: function (v) { logQ = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الـnonce', en: 'Nonce kind' }, value: 'random',
      options: [{ value: 'random', label: { ar: 'عشوائي 96 بت', en: 'random 96-bit' } }, { value: 'counter', label: { ar: 'عدّاد 64 بت', en: '64-bit counter' } }],
      onchange: function (v) { mode = v; draw(); }
    });
    var mode = 'random';
    CU.note(api.panel, api.t(
      '<b>القاعدة العملية:</b> عدّاد لو تقدر تخزّنه بأمان، عشوائي + سقف 2³² لو لأ، وإعادة توليد المفتاح قبل السقف. الأرقام هنا محسوبة بالمعادلة نفسها على الشاشة.',
      '<b>Rule of thumb:</b> a counter if you can store it safely, random with the 2³² ceiling if you cannot, and rekey before the ceiling. The numbers here are computed live from the formula itself.'));

    // احتمال التصادم في مساحة 2^96 قيمة (تقريب عيد الميلاد).
    // بنحسبه في الفضاء اللوغاريتمي: 1 - exp(-x) بيساوي صفر عدديًا لما x يبقى
    // أصغر من دقة العدد العشري، مع إن الاحتمال مش صفر — وده كان بيقص المنحنى.
    function log10prob(q) {
      var x = (q * (q - 1)) / Math.pow(2, 97);
      if (x < 1e-8) return (Math.log(q) + Math.log(Math.max(q - 1, 1)) - 97 * Math.LN2) / Math.LN10;
      return Math.log(-Math.expm1(-x)) / Math.LN10;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var q = Math.pow(2, logQ);
      var l10p = mode === 'random' ? log10prob(q) : LO;
      var x0 = 40, gw = w - 90, gh = h - 90, y0 = 44;

      // محور + منحنى الاحتمال (لوغاريتمي على المحورين)
      ctx.strokeStyle = 'rgba(120,150,190,0.35)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x0, y0 + gh); ctx.lineTo(x0 + gw, y0 + gh); ctx.stroke();
      CU.label(ctx, api.t('احتمال التصادم', 'collision chance'), x0 - 6, y0 + 6, '#6b7f99', { size: 9.5, align: 'left' });
      CU.label(ctx, '2^16', x0, y0 + gh + 16, '#6b7f99', { size: 9 });
      CU.label(ctx, '2^32', x0 + gw / 2, y0 + gh + 16, '#6b7f99', { size: 9, align: 'center' });
      CU.label(ctx, '2^48', x0 + gw, y0 + gh + 16, '#6b7f99', { size: 9, align: 'right' });

      // المنحنى: المحور الأفقي لوغاريتم عدد الرسائل، والرأسي لوغاريتم الاحتمال
      // من 2^-30 (تحت) لـ 2^0 (فوق) — خط مستقيم تقريبًا لأن p ≈ q²/2⁹⁷
      var LO = -30, HI = 0;
      function px(lx) { return x0 + ((lx - 16) / 32) * gw; }
      function py(l10) { return y0 + gh - ((Math.max(LO, Math.min(HI, l10)) - LO) / (HI - LO)) * gh; }
      ctx.beginPath();
      for (var lx = 16; lx <= 48; lx += 0.25) {
        var l10 = log10prob(Math.pow(2, lx));
        if (lx === 16) ctx.moveTo(px(lx), py(l10)); else ctx.lineTo(px(lx), py(l10));
      }
      ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 2; ctx.stroke();
      // خطوط إرشاد أفقية عند 2^-20 و2^-10
      [LO, -20, -10, HI].forEach(function (lv) {
        ctx.strokeStyle = 'rgba(120,150,190,0.14)'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(x0, py(lv)); ctx.lineTo(x0 + gw, py(lv)); ctx.stroke();
        CU.label(ctx, '2^' + lv, x0 + gw + 4, py(lv) + 3, '#6b7f99', { size: 8.5 });
      });

      // خط سقف NIST عند 2^32
      var cx = x0 + gw / 2;
      ctx.setLineDash([4, 4]); ctx.strokeStyle = '#ef6472'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(cx, y0); ctx.lineTo(cx, y0 + gh); ctx.stroke(); ctx.setLineDash([]);
      CU.label(ctx, api.t('سقف NIST', 'NIST ceiling'), cx + 6, y0 + 14, '#ef6472', { size: 9.5 });

      // مؤشر الموضع الحالي
      var mx = px(logQ);
      var my = py(mode === 'counter' ? LO : log10prob(q));
      ctx.fillStyle = mode === 'random' ? '#37d6c2' : '#5bd97a';
      ctx.beginPath(); ctx.arc(mx, mode === 'random' ? my : y0 + gh, 5, 0, 7); ctx.fill();

      CU.label(ctx, mode === 'counter'
        ? api.t('عدّاد: صفر تصادم لحد 2^64', 'counter: zero collisions until 2^64')
        : api.t('عشوائي: 2^96 قيمة ممكنة', 'random: 2^96 possible values'),
        x0, y0 + gh - 8, mode === 'random' ? '#93a6c0' : '#5bd97a', { size: 10 });

      mP.set(mode === 'counter' ? api.t('0', '0') : '\u202A2^' + (l10p / Math.log10(2)).toFixed(1) + '\u202C');
      mQ.set('2^' + logQ);
      var over = mode === 'random' && logQ > 32;
      mV.set(over ? api.t('تجاوز السقف', 'over the ceiling') : api.t('داخل الحد', 'within limits'));
      mV.tone(over ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الـnonce مساحة بتستهلكها. عشوائي 96 بت ليه سقف، والعدّاد ملوش سقف عملي — بس لازم يبقى حالة محفوظة مش رقم عابر.',
      '<b>Takeaway:</b> a nonce is a space you spend. Random 96-bit has a ceiling; a counter has none in practice, but it must be stored state, not a passing number.'));
    api.anim(function () { draw(); });
    draw();
  }
});
