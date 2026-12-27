LAB.define({
  id: 'enigma', num: 9, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="2.4"/><path d="M12 4.5v3M12 16.5v3M4.5 12h3M16.5 12h3"/></svg>',
  title: { ar: 'إنجما: دوّارات بتدور كل ضغطة', en: 'Enigma: rotors that move on every key' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'كل حرف بيمر على 3 دوّارات ومرآة. الدوّارات بتدور، فكل حرف بيتشفّر بترتيب مختلف — لكن ولا حرف بيشفّر نفسه أبدًا.', en: 'Each letter runs through three rotors and a reflector. The rotors move, so every letter is enciphered with a different wiring, but no letter ever encrypts to itself.' },
  fact: {
    ar: 'إنجما بتشفّر بالتيار الكهربي: الضغطة بتعدّي من لوحة المفاتيح عبر الدوّارات الثلاثة (كل دوّار بيعمل تبديل)، تنعكس من العاكس (reflector)، وترجع بنفس الطريق. الدوّار الأيمن بيدور كل ضغطة، واللي بعده بيتحرك عند «السنّة» (notch)، ومعاها بيحصل «الخطوة المزدوجة» الشهيرة. العاكس بيضمن إن التشفير هو نفسه الفك (لو ضغطت نفس الحرف تاني بنفس الإعداد)، وبيضمن كمان إن مفيش حرف بيشفّر نفسه — وده بالظبط اللي سمح لـ Bletchley Park يستبعد ملايين الاحتمالات. مساحة المفاتيح كانت حوالي 1.6×10²⁰، لكن الهجمات استخدمت بنية الآلة نفسها مش التجربة العمياء.',
    en: 'Enigma enciphered electrically: a key press passed through three rotors, hit a reflector and came back. The right rotor moved every press, the next one at its notch, which produced the famous double step. The reflector made encryption its own inverse and guaranteed that no letter ever enciphered to itself, and that guarantee let Bletchley Park discard millions of possibilities. The keyspace was about 1.6×10²⁰, yet the attacks exploited the machine’s structure rather than brute force.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط حروفًا وشوف المسار بيتغيّر مع دوران الدوّارات. بعدين اضغط «اختبر كل الحروف» — هتلاقي ولا حرف طالع نفسه.',
    en: '<b>Try this:</b> press letters and watch the path change as the rotors turn, then press “Test every letter”: no letter ever comes out as itself.'
  },
  schematic: true,
  source: { label: 'Enigma machine — rotor stepping and reflector (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Enigma_machine' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var ROTORS = [
      { w: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ', notch: 'Q', name: 'I' },
      { w: 'AJDKSIRUXBLHWTMCQGZNPYFVOE', notch: 'E', name: 'II' },
      { w: 'BDFHJLCPRTXVZNYEIWGAKMUSQO', notch: 'V', name: 'III' }
    ];
    var REFLECTOR = 'YRUHQSLDPXNGOKMIEBFZCWVJAT';
    var pos = [0, 0, 0];      // مواضع الدوّارات الثلاثة (0 = A)
    var letter = 'A';

    function step() {
      // الخطوة المزدوجة: لو الدوّار الأوسط على السنّة، هو والأيسر بيدوروا
      var atNotch = function (i) { return AL[pos[i]] === ROTORS[i].notch; };
      if (atNotch(1)) { pos[1] = (pos[1] + 1) % 26; pos[0] = (pos[0] + 1) % 26; }
      else if (atNotch(2)) { pos[1] = (pos[1] + 1) % 26; }
      pos[2] = (pos[2] + 1) % 26;
    }
    // تمرير حرف عبر دوّار للأمام أو للخلف (مع إزاحة الموضع)
    function through(i, c, back) {
      var w = ROTORS[i].w, off = pos[i];
      var idx = AL.indexOf(c);
      if (!back) {
        var out = w[(idx + off + 26) % 26];
        return AL[(AL.indexOf(out) - off + 26) % 26];
      }
      // العكس: ندور على الحرف في أسلاك الدوّار ثم نطرح الإزاحة
      var j = w.indexOf(c);
      return AL[(j - off + 26) % 26];
    }
    // المسار الكامل: يمين ← وسط ← شمال ← عاكس ← شمال ← وسط ← يمين
    function trace(c) {
      var path = [{ stage: 'in', c: c }];
      var x = through(2, c, false); path.push({ stage: 'r3', c: x });
      x = through(1, x, false); path.push({ stage: 'r2', c: x });
      x = through(0, x, false); path.push({ stage: 'r1', c: x });
      x = REFLECTOR[AL.indexOf(x)]; path.push({ stage: 'ref', c: x });
      x = through(0, x, true); path.push({ stage: 'r1b', c: x });
      x = through(1, x, true); path.push({ stage: 'r2b', c: x });
      x = through(2, x, true); path.push({ stage: 'r3b', c: x });
      return { out: x, path: path };
    }

    var mOut = api.metric({ label: { ar: 'الناتج', en: 'Output' } });
    var mPos = api.metric({ label: { ar: 'المواضع', en: 'Rotor positions' } });
    var mSelf = api.metric({ label: { ar: 'حروف بتشفّر نفسها', en: 'Self-encrypting letters' } });
    var mKeys = api.metric({ label: { ar: 'مساحة المفاتيح', en: 'Keyspace' } });

    api.ui.text(api.panel, { label: { ar: 'اضغط حرفًا (A–Z)', en: 'Press a letter (A–Z)' }, value: 'A', maxLength: 1, oninput: function (v) { letter = ((v || 'A').toUpperCase().match(/[A-Z]/) || ['A'])[0]; draw(); } });
    api.ui.slider(api.panel, { label: { ar: 'الدوّار الأيمن', en: 'Right rotor' }, min: 0, max: 25, step: 1, value: 0, format: function (v) { return AL[v]; }, oninput: function (v) { pos[2] = v; draw(); } });
    api.ui.slider(api.panel, { label: { ar: 'الدوّار الأوسط', en: 'Middle rotor' }, min: 0, max: 25, step: 1, value: 0, format: function (v) { return AL[v]; }, oninput: function (v) { pos[1] = v; draw(); } });
    CU.action(api.panel, api.t('دوّر الدوّار (خطوة)', 'Step the rotors'), function () { step(); draw(); });
    CU.action(api.panel, api.t('اختبر كل الحروف', 'Test every letter'), function () {
      var self = 0;
      for (var i = 0; i < 26; i++) if (trace(AL[i]).out === AL[i]) self++;
      mSelf.set(self + ' / 26');
      mSelf.tone(self === 0 ? '#5bd97a' : '#ef6472');
    });

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var r = trace(letter);
      // المسار: كل مرحلة بتستقبل حرفًا وتسلم حرفًا — بنعرض الاتنين في الصندوق
      var stages = [
        { k: 'in', t: api.t('الدخل', 'Input') }, { k: 'r3', t: 'III' }, { k: 'r2', t: 'II' }, { k: 'r1', t: 'I' },
        { k: 'ref', t: api.t('العاكس', 'Reflector') }, { k: 'r1b', t: 'I' }, { k: 'r2b', t: 'II' }, { k: 'r3b', t: 'III' }
      ];
      var n = stages.length, bw = Math.min(104, (w - 50) / n), x0 = 24, y0 = 44;
      var midY = y0 + 32;
      r.path.forEach(function (p, i) {
        var x = x0 + i * bw;
        var isRef = p.stage === 'ref';
        var isBack = i > 4;
        var edge = isRef ? 'rgba(239,100,114,0.6)' : (isBack ? 'rgba(247,178,63,0.45)' : 'rgba(55,214,194,0.4)');
        CU.box(ctx, x, y0, bw - 8, 64, isRef ? 'rgba(239,100,114,0.12)' : (isBack ? 'rgba(247,178,63,0.07)' : 'rgba(55,214,194,0.08)'), edge, 8);
        CU.label(ctx, stages[i].t, x + (bw - 8) / 2, y0 + 15, '#93a6c0', { align: 'center', size: 9.5 });
        // الحرف الداخل ← الحرف الخارج
        var inC = i === 0 ? p.c : r.path[i - 1].c;
        CU.label(ctx, inC, x + (bw - 8) / 2 - 13, y0 + 42, '#8fa3bd', { align: 'center', size: 15, mono: true });
        CU.label(ctx, '→', x + (bw - 8) / 2, y0 + 42, 'rgba(120,160,200,0.6)', { align: 'center', size: 11 });
        CU.label(ctx, p.c, x + (bw - 8) / 2 + 14, y0 + 42, isRef ? '#ef6472' : '#eaf1fa', { align: 'center', size: 15, mono: true });
        // سلك يربط المرحلة باللي بعدها
        if (i < r.path.length - 1) CU.arrow(ctx, x + bw - 8, midY, x + bw - 1, midY, isBack ? 'rgba(247,178,63,0.7)' : 'rgba(120,160,200,0.55)');
      });
      // مسار الرجوع: خط تحت الصناديق من العاكس للدوّار الأيمن
      var refX = x0 + 4 * bw + (bw - 8) / 2;
      var backY = y0 + 84;
      ctx.save();
      ctx.strokeStyle = 'rgba(247,178,63,0.45)'; ctx.lineWidth = 1.2; ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(refX, y0 + 66);
      ctx.lineTo(refX, backY);
      ctx.lineTo(x0 + 7 * bw + (bw - 8) / 2, backY);
      ctx.stroke();
      ctx.restore();
      CU.arrow(ctx, x0 + 7 * bw + (bw - 8) / 2 - 10, backY, x0 + 7 * bw + (bw - 8) / 2 - 1, backY, 'rgba(247,178,63,0.7)');
      CU.label(ctx, api.t('الرجوع بعد العاكس (نفس الدوّارات بترتيب معاكس)', 'return leg after the reflector (same rotors, reverse order)'),
        x0, backY + 16, 'rgba(247,178,63,0.75)', { size: 9.5 });
      // أسلاك كل دوّار في موضعه الحالي: أول 13 حرفًا من التوصيل بعد الإزاحة
      for (var ri = 0; ri < 3; ri++) {
        var yy = backY + 40 + ri * 18;
        CU.label(ctx, ROTORS[ri].name + ' ', x0, yy + 8, '#9a8cf8', { size: 10, mono: true });
        for (var k = 0; k < 13; k++) {
          var idx2 = (k + pos[ri]) % 26;
          CU.label(ctx, ROTORS[ri].w[idx2], x0 + 30 + k * 15, yy + 8, 'rgba(160,185,215,0.8)', { size: 10, mono: true });
        }
        CU.label(ctx, '…', x0 + 30 + 13 * 15, yy + 8, 'rgba(120,150,190,0.6)', { size: 10 });
      }
      CU.label(ctx, api.t('مواضع الدوّارات: ', 'Rotor positions: ') + AL[pos[0]] + AL[pos[1]] + AL[pos[2]],
        x0, backY + 40 + 3 * 18 + 4, '#9a8cf8', { size: 11, mono: true });

      // العاكس: مفيش حرف بيرجع نفسه
      var selfList = [];
      for (var i = 0; i < 26; i++) if (trace(AL[i]).out === AL[i]) selfList.push(AL[i]);
      CU.label(ctx, api.t('العاكس بيمنع الحرف إنه يشفّر نفسه — ' + (selfList.length ? 'خطأ: ' + selfList.join(',') : 'ولا حرف، زي الآلة الحقيقية'),
        'The reflector prevents self-encryption — ' + (selfList.length ? 'error: ' + selfList.join(',') : 'no letter, as on the real machine')),
        x0, h - 26, selfList.length ? '#ef6472' : '#5bd97a', { size: 11 });

      mOut.set(r.out);
      mPos.set(AL[pos[0]] + AL[pos[1]] + AL[pos[2]]);
      mKeys.set('1.6×10²⁰');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> تعقيد الميكانيكا مش أمان. إنجما كان عندها 10²⁰ مفتاح، لكن خاصية واحدة (مفيش حرف بيشفّر نفسه) + انعكاسية الآلة = مدخل لكسرها. الأمان بيسقط بأضعف خاصية، مش بأقوى مفتاح.',
      '<b>Takeaway:</b> Mechanical complexity is not security. Enigma had 10²⁰ keys, yet one property (no letter maps to itself) plus the machine’s reciprocity opened the door. Security falls at the weakest property, not the largest key.'));
    api.anim(function () { draw(); });
    draw();
  }
});
