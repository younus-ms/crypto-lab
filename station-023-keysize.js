LAB.define({
  id: 'keysize', num: 23, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 20V9M11 20V5M17 20v-7M23 20V3" opacity=".7"/><path d="M3 20h19"/></svg>',
  title: { ar: 'طول المفتاح: الرقم اللي بيحدد التكلفة', en: 'Key length: the number that sets the cost' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'كل بت زيادة بيضاعف العمل المطلوب. 56 بت اتكسرت سنة 1998؛ 128 بت مش هتتكسر بالطريقة دي.', en: 'Every extra bit doubles the work. 56 bits fell in 1998; 128 bits will not fall that way.' },
  fact: {
    ar: 'التجربة الشاملة معناها تجربة كل المفاتيح: 2^n. DES بمفتاح 56 بت = 7.2×10¹⁶ مفتاح، واتكسر فعليًا سنة 1998 في 56 ساعة بجهاز مخصص (Deep Crack). AES-128 = 3.4×10³⁸ مفتاح. بمعدل 10¹⁸ مفتاح/ثانية (أقوى عتاد متخصص متاح) الشغل ده بياخد 10¹³ سنة — أطول من عمر الكون بحوالي ألف مرة. عشان كده الطول هو اللي بيحمي، والخوارزمية بتضمن إن مفيش طريق أسرع من التجربة.',
    en: 'Brute force means trying every key: 2^n. DES with 56 bits is 7.2×10¹⁶ keys and was actually broken in 1998 in 56 hours on purpose-built hardware (Deep Crack). AES-128 is 3.4×10³⁸ keys. At 10¹⁸ keys per second (the strongest specialised hardware available) that takes about 10¹³ years, roughly a thousand times the age of the universe. Length is what protects you, and the cipher’s job is to guarantee there is no shortcut around the search.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك الطول من 56 لـ 128 وشوف الزمن بيقفز من ساعات لـ «أطول من الكون». كل 10 بت ≈ ×1000 في الزمن.',
    en: '<b>Try this:</b> move from 56 to 128 bits and watch the time jump from hours to longer than the universe; every 10 bits is roughly ×1000.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-57 Part 1 — key strength; DES cracking record (EFF Deep Crack, 1998)', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var bits = 128, rate = 1e18;
    var mKeys = api.metric({ label: { ar: 'عدد المفاتيح', en: 'Keys' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' } });
    var mYear = api.metric({ label: { ar: 'بالمقارنة', en: 'Compared to' } });

    api.ui.slider(api.panel, {
      label: { ar: 'طول المفتاح', en: 'Key length' }, min: 40, max: 256, step: 8, value: 128,
      format: function (v) { return v + ' bit'; }, oninput: function (v) { bits = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'سرعة العتاد', en: 'Hardware rate' }, min: 9, max: 24, step: 1, value: 18,
      format: function (v) { return '10^' + v + ' /s'; }, oninput: function (v) { rate = Math.pow(10, v); draw(); }
    });
    CU.note(api.panel, api.t('<b>ملاحظة:</b> الهجوم بيفترض إن مفيش ضعف في الخوارزمية ولا في التنفيذ. الواقع إن الأنظمة بتتكسر من الحشو والتوقيت والمفاتيح الضعيفة، مش من التجربة الشاملة.', '<b>Note:</b> the attack assumes no weakness in the cipher or its implementation. Real systems break through padding, timing and weak keys, not through exhaustive search.'));

    function human(sec) {
      var u = [[60, 'ثانية', 's'], [60, 'دقيقة', 'min'], [24, 'ساعة', 'h'], [365, 'يوم', 'day'], [1000, 'سنة', 'yr']];
      var v = sec, i = 0, names = [['ثانية', 's'], ['دقيقة', 'min'], ['ساعة', 'h'], ['يوم', 'day'], ['سنة', 'yr']];
      var lim = [60, 3600, 86400, 31536000, 31536000 * 1000];
      if (sec < 60) return sec.toFixed(1) + ' ' + api.t('ثانية', 's');
      if (sec < 3600) return (sec / 60).toFixed(1) + ' ' + api.t('دقيقة', 'min');
      if (sec < 86400) return (sec / 3600).toFixed(1) + ' ' + api.t('ساعة', 'h');
      if (sec < 31536000) return (sec / 86400).toFixed(1) + ' ' + api.t('يوم', 'days');
      var yr = sec / 31536000;
      if (yr < 1e6) return CR.fmt(yr, 0) + ' ' + api.t('سنة', 'years');
      if (yr < 1.38e10) return '10^' + Math.log10(yr).toFixed(1) + ' ' + api.t('سنة', 'yr');
      return '10^' + Math.log10(yr).toFixed(1) + ' ' + api.t('سنة', 'yr');
    }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var keys = Math.pow(2, bits), sec = keys / rate;
      var uni = 13.8e9; // عمر الكون بالسنين
      var x0 = 26, y0 = 58, gw = w - 52;
      // شريط لوغاريتمي: من ثانية لـ 10^20 سنة
      var yrs = sec / 31536000;
      var frac = Math.max(0, Math.min(1, (Math.log10(Math.max(1, yrs)) + 1) / 22));
      CU.label(ctx, api.t('الزمن اللازم للتجربة الشاملة (مقياس لوغاريتمي)', 'time for exhaustive search (log scale)'), x0, y0 - 12, '#93a6c0', { size: 10.5 });
      CU.bar(ctx, x0, y0, gw, 22, frac, sec < 86400 ? '#ef6472' : (yrs < uni ? '#f7b23f' : '#5bd97a'), 'rgba(120,150,190,0.12)');
      // علامات مرجعية
      var marks = [{ t: api.t('ساعة', '1 hour'), v: 1 / 8760 }, { t: api.t('سنة', '1 year'), v: 1 }, { t: api.t('عمر الكون', 'age of universe'), v: uni }];
      marks.forEach(function (m) {
        var f = (Math.log10(Math.max(1e-9, m.v)) + 1) / 22;
        ctx.strokeStyle = 'rgba(160,185,215,0.45)'; ctx.beginPath();
        ctx.moveTo(x0 + f * gw, y0 - 6); ctx.lineTo(x0 + f * gw, y0 + 28); ctx.stroke();
        CU.label(ctx, m.t, x0 + f * gw, y0 + 42, '#6b7f99', { size: 9, align: 'center' });
      });

      CU.label(ctx, api.t('2^' + bits + ' مفتاح', '2^' + bits + ' keys') + '  =  ' + (keys > 1e15 ? '10^' + Math.log10(keys).toFixed(1) : CR.fmt(keys, 0)),
        x0, y0 + 70, '#eaf1fa', { size: 13, mono: false });
      CU.label(ctx, api.t('الزمن: ', 'time: ') + human(sec), x0, y0 + 94, yrs > uni ? '#5bd97a' : '#f7b23f', { size: 14 });
      CU.label(ctx, yrs > uni ? api.t('أطول من عمر الكون (' + (yrs / uni).toExponential(1) + ' مرة)', 'longer than the age of the universe (' + (yrs / uni).toExponential(1) + 'x)')
        : api.t('في المتناول', 'within reach'), x0, y0 + 116, yrs > uni ? '#5bd97a' : '#ef6472', { size: 11 });

      mKeys.set(keys > 1e15 ? '10^' + Math.log10(keys).toFixed(1) : CR.fmt(keys, 0));
      mTime.set(human(sec));
      mYear.set(yrs > uni ? api.t('أطول من الكون', 'beyond the universe') : api.t('ممكن', 'feasible'));
      mYear.tone(yrs > uni ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الطول هو خط الدفاع الأخير: كل بت بيضاعف التكلفة. 56 بت مش كفاية من 1998، و128 بت بتخلي التجربة الشاملة مستحيلة فيزيائيًا.',
      '<b>Takeaway:</b> Length is the last line: every bit doubles the cost. 56 bits stopped being enough in 1998; 128 bits puts exhaustive search out of physical reach.'));
    api.anim(function () { draw(); });
    draw();
  }
});
