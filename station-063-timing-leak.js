LAB.define({
  id: 'timing-leak', num: 63, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="13" r="7"/><path d="M12 9v4l3 2"/><path d="M9 3h6"/></svg>',
  title: { ar: 'تسريب بالوقت: المقارنة اللي بتقف بدري', en: 'Timing leak: the comparison that stops early' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'مقارنة بتخرج عند أول بايت مختلف: عدد العمليات اللي عملتها يقولك كم بايت كنت صح.', en: 'A comparison that exits at the first differing byte: the number of operations it ran tells you how many bytes you had right.' },
  fact: {
    ar: 'لما المقارنة بتخرج عند أول اختلاف، الشغل اللي بتعمله بيعتمد على طول البادئة الصحيحة — بايت واحد بيتقارن، أو ستة. المهاجم يجرب ٢٥٦ قيمة للبايت الأول وياخد الأكثر شغلًا، لأنها اللي عدّت للبايت التاني. بعد كده يثبّتها ويكرر. النتيجة: ٢٥٦×٦ محاولة بدل 2⁴⁸. ده هجوم Kocher (1996) في أبسط صوره، وبيشتغل على مقارنات الرموز والمفاتيح وأي == على بيانات سرية. الحل: مقارنة بتمشي على كل البايتات دايمًا (المحطة الجاية).',
    en: 'When a comparison exits at the first difference, the work it does depends on the length of the correct prefix: one byte compared, or six. The attacker tries 256 values for the first byte and keeps the one that did the most work, because that is the one that moved on to the second byte. Pin it and repeat. The result is 256×6 attempts instead of 2⁴⁸. This is Kocher’s 1996 attack in its simplest form, and it applies to token checks, key checks and any == over secret data. The fix is a comparison that always walks every byte (next station).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «هاجم» — المحطة بتعدّ عمليات المقارنة لكل احتمال وتستنتج البايت واحد ورا التاني. الرمز بيتكشف قدامك.',
    en: '<b>Try this:</b> press “attack”: the station counts comparison operations for every candidate and infers the bytes one at a time. Watch the token come out.'
  },
  schematic: false,
  source: { label: 'Kocher, Timing Attacks on Implementations of DH, RSA, DSS (CRYPTO 1996); Boneh & Brumley, Remote Timing Attacks are Practical (2003)', url: 'https://www.paulkocher.com/TimingAttacks.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var SECRET = [0x9c, 0x4f, 0x21, 0xe7, 0x38, 0x5a];
    var recovered = [], lastTimes = null, lastBest = 0;

    var mBytes = api.metric({ label: { ar: 'بايتات مكشوفة', en: 'Bytes recovered' } });
    var mOps = api.metric({ label: { ar: 'عمليات', en: 'Operations' } });
    var mTotal = api.metric({ label: { ar: 'محاولات', en: 'Attempts' } });

    api.ui.button(api.panel, { label: { ar: 'هاجم', en: 'Attack' }, primary: true, onclick: function () { attack(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر', en: 'Reset' }, onclick: function () { recovered = []; lastTimes = null; draw(); } });
    CU.note(api.panel, api.t(
      '<b>تبسيط معلن:</b> الزمن هنا مُنمذَج بعدد عمليات المقارنة اللي الكود عملها، مش بساعة حقيقية. السبب إن ساعة المتصفح ضجيجها أكبر من الفرق بين بايت وستة. في كود حقيقي كل عملية بتاخد وقت، والفرق بيتقاس بآلاف العينات — والمبدأ واحد: الشغل بيتغيّر مع البادئة الصحيحة.',
      '<b>Declared reduction:</b> time here is modelled as the number of comparison operations the code performed, not as a wall clock. The browser clock is noisier than the difference between one byte and six. In real code each operation takes time and the difference is measured over thousands of samples; the principle is the same: the work changes with the correct prefix.'));

    // مقارنة ضعيفة: بترجع عدد البايتات اللي قارنتها فعلاً (زي الخروج عند أول اختلاف)
    function leakyOps(guess) {
      var ops = 0;
      for (var i = 0; i < SECRET.length; i++) {
        ops++;
        if (guess[i] !== SECRET[i]) return ops;
      }
      return ops;
    }

    function leakyEqual(guess) {
      for (var i = 0; i < SECRET.length; i++) if (guess[i] !== SECRET[i]) return false;
      return true;
    }

    function attack() {
      recovered = [];
      var prefix = [], total = 0;
      for (var pos = 0; pos < SECRET.length - 1; pos++) {
        var times = [], best = 0, bestOps = -1;
        for (var cand = 0; cand < 256; cand++) {
          var ops = leakyOps(prefix.concat([cand]));
          total++;
          times.push(ops);
          if (ops > bestOps) { bestOps = ops; best = cand; }
        }
        prefix.push(best);
        recovered.push(best);
        lastTimes = times; lastBest = best;
      }
      for (var last = 0; last < 256; last++) {
        total++;
        if (leakyEqual(prefix.concat([last]))) { recovered.push(last); break; }
      }
      st._total = total;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('الرمز المستهدف (المفروض سرّ)', 'the target token (meant to be secret)'), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, SECRET, { cw: 28, ch: 18, cols: 6, size: 9, color: '#6b7f99' });

      y += 50;
      CU.label(ctx, api.t('اللي الهجوم وصله', 'what the attack recovered'), x, y, '#93a6c0', { size: 10 });
      if (recovered.length) {
        CU.hexGrid(ctx, x, y + 10, recovered, { cw: 28, ch: 18, cols: 6, size: 9, color: '#ef6472' });
      } else {
        CU.label(ctx, api.t('لسه', 'not yet'), x + 6, y + 18, '#6b7f99', { size: 9.5 });
      }

      y += 52;
      if (lastTimes) {
        CU.label(ctx, api.t('عمليات المقارنة لكل احتمال في آخر بايت (الأعلى = الصح)', 'comparison operations per candidate for the last byte (highest = correct)'), x, y, '#93a6c0', { size: 10 });
        y += 10;
        var gw = Math.min(430, w - 60), gh = 64;
        CU.box(ctx, x, y, gw, gh, '#070d18', '#1c2740', 6);
        var maxOps = Math.max.apply(null, lastTimes);
        lastTimes.forEach(function (t, i) {
          var px = x + 8 + (i / 256) * (gw - 16);
          var bh = Math.max(1, (t / maxOps) * (gh - 14));
          ctx.fillStyle = i === lastBest ? '#ef6472' : 'rgba(55,214,194,0.4)';
          ctx.fillRect(px, y + gh - 6 - bh, Math.max(1, (gw - 16) / 256 - 0.6), bh);
        });
        CU.label(ctx, api.t('الاحتمال ' + lastBest + ' عمل شغلًا أكتر — يعني عدّى للبايت اللي بعده',
          'candidate ' + lastBest + ' did more work, so it moved on to the next byte'), x, y + gh + 18, '#ef6472', { size: 9.5 });
        y += gh + 32;
      }
      CU.label(ctx, api.t('المحاولات: ٢٥٦ × ٥ بالوقت + ٢٥٦ للأخير = 1,536 بدل 2⁴⁸', 'attempts: 256 x 5 by timing + 256 for the last byte = 1,536 instead of 2^48'), x, y, '#f7b23f', { size: 10 });

      mBytes.set(recovered.length + ' / 6');
      mBytes.tone(recovered.length ? '#ef6472' : '#6b7f99');
      mOps.set(lastTimes ? String(Math.max.apply(null, lastTimes)) : '-');
      mTotal.set(st._total ? String(st._total) : '-');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> أي مقارنة سرّية بتخرج بدري بتسرّب. الوقت قناة تسريب زي أي قناة تانية، والمقارنة لازم تلمس كل بايت دايمًا.',
      '<b>Takeaway:</b> any secret comparison that exits early leaks. Time is a channel like any other, and a comparison must always touch every byte.'));
    api.anim(function () { draw(); });
    attack();
  }
});
