LAB.define({
  id: 'aes-rounds', num: 11, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 9.3h16M4 14.6h16M9.3 4v16M14.6 4v16"/></svg>',
  title: { ar: 'AES: عشر جولات على 16 بايت', en: 'AES: ten rounds over sixteen bytes' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'الحالة 4×4 بايت. كل جولة: تبديل بالـ S-box، إزاحة صفوف، خلط أعمدة، ثم مفتاح الجولة.', en: 'The state is 4×4 bytes. Each round: S-box substitution, row shift, column mixing, then the round key.' },
  fact: {
    ar: 'AES-128 بيشتغل على بلوك 16 بايت (128 بت) ومفتاح 128 بت، وفي 10 جولات. كل جولة أربع خطوات: (1) SubBytes — كل بايت يتعوّض بقيمة من جدول S-box غير خطي، (2) ShiftRows — الصفوف بتتزحزح، (3) MixColumns — كل عمود بيتضرب في مصفوفة على GF(2^8)، (4) AddRoundKey — XOR مع مفتاح الجولة. الجولة الأخيرة بدون MixColumns. الخطوة الوحيدة اللي بتضيف السرّية هي AddRoundKey؛ التلاتة التانية بتعمل خلط (confusion وdiffusion) عشان يبقى استخراج المفتاح مستحيل عمليًا.',
    en: 'AES-128 works on a 16-byte (128-bit) block with a 128-bit key over 10 rounds. Each round has four steps: SubBytes (every byte replaced by a non-linear S-box value), ShiftRows (rows rotate), MixColumns (each column multiplied by a fixed matrix over GF(2^8)), and AddRoundKey (XOR with the round key). The final round skips MixColumns. Only AddRoundKey adds secrecy; the other three create the confusion and diffusion that make key recovery infeasible.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «الجولة» من 0 لـ 10 وشوف الحالة بتتغيّر خطوة بخطوة. غيّر بايت واحد في الدخل وشوف كل البايتات بتتغيّر بعد جولتين.',
    en: '<b>Try this:</b> move the round slider from 0 to 10 and watch the state change step by step, then change one input byte and watch every byte change within two rounds.'
  },
  schematic: true,
  source: { label: 'FIPS-197 — Advanced Encryption Standard', url: 'https://csrc.nist.gov/pubs/fips/197/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.56 });
    var key = CR.unhex('000102030405060708090a0b0c0d0e0f');
    var input = CR.unhex('00112233445566778899aabbccddeeff');
    var round = 1;
    var ks = CR.aesExpand(key);

    var mRound = api.metric({ label: { ar: 'الجولة', en: 'Round' } });
    var mSub = api.metric({ label: { ar: 'SubBytes', en: 'SubBytes' } });
    var mDiff = api.metric({ label: { ar: 'بايتات متغيّرة', en: 'Bytes changed' } });

    api.ui.slider(api.panel, {
      label: { ar: 'الجولة', en: 'Round' }, min: 0, max: 10, step: 1, value: 1,
      format: function (v) { return v + ' / 10'; }, oninput: function (v) { round = v; draw(); }
    });
    api.ui.text(api.panel, { label: { ar: 'الدخل (32 hex)', en: 'Input (32 hex)' }, value: CR.hex(input), maxLength: 32, oninput: function (v) { var b = CR.unhex(v); if (b.length === 16) { input = b; draw(); } } });
    CU.note(api.panel, api.t('<b>ملاحظة:</b> الحالة بتتكتب عمودًا عمودًا: أول 4 بايت = العمود الأول. الترتيب ده جزء من المعيار (FIPS-197).', '<b>Note:</b> the state is filled column by column: the first 4 bytes are the first column. That order is part of the standard (FIPS-197).'));

    // خطوات الجولة بالترتيب مع الحالة بعد كل خطوة
    function steps() {
      var s = input.slice(), out = [{ name: 'AddRoundKey r0', st: s.slice() }];
      for (var r = 1; r <= 10; r++) {
        var t = s.slice();
        for (var i = 0; i < 16; i++) t[i] = CR.SBOX[t[i]];
        out.push({ name: 'SubBytes', st: t.slice() });
        var sh = t.slice();
        for (var row = 1; row < 4; row++) for (var c = 0; c < 4; c++) sh[row + 4 * c] = t[row + 4 * ((c + row) % 4)];
        out.push({ name: 'ShiftRows', st: sh.slice() });
        if (r !== 10) {
          var mx = sh.slice();
          for (c = 0; c < 4; c++) {
            var i0 = 4 * c, a0 = sh[i0], a1 = sh[i0 + 1], a2 = sh[i0 + 2], a3 = sh[i0 + 3];
            mx[i0] = CR.gmul(a0, 2) ^ CR.gmul(a1, 3) ^ a2 ^ a3;
            mx[i0 + 1] = a0 ^ CR.gmul(a1, 2) ^ CR.gmul(a2, 3) ^ a3;
            mx[i0 + 2] = a0 ^ a1 ^ CR.gmul(a2, 2) ^ CR.gmul(a3, 3);
            mx[i0 + 3] = CR.gmul(a0, 3) ^ a1 ^ a2 ^ CR.gmul(a3, 2);
          }
          out.push({ name: 'MixColumns', st: mx.slice() });
        }
        var ak = sh.slice();
        for (i = 0; i < 16; i++) ak[i] ^= ks.w[r * 16 + i];
        out.push({ name: 'AddRoundKey r' + r, st: ak.slice() });
        s = ak;
      }
      return out;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var all = steps();
      // نختار آخر خطوة في الجولة المطلوبة
      var upto = all.filter(function (x, i) { return i <= round * 4; }).slice(-1)[0];
      var cur = upto.st;
      var prevState = round === 0 ? input : all[Math.min(all.length - 1, round * 4 - 4)].st;

      var cs = Math.min(46, (w - 120) / 4), gx = 34, gy = 74;
      CU.label(ctx, api.t('الحالة بعد: ', 'State after: ') + upto.name, gx, gy - 18, '#93a6c0', { size: 11 });
      for (var i = 0; i < 16; i++) {
        var r = i % 4, c = Math.floor(i / 4);
        var x = gx + c * cs, y = gy + r * cs;
        var ch = cur[i] !== prevState[i];
        CU.box(ctx, x + 2, y + 2, cs - 5, cs - 5, ch ? 'rgba(247,178,63,0.16)' : 'rgba(12,20,33,0.9)', ch ? 'rgba(247,178,63,0.6)' : '#1a2941', 6);
        CU.label(ctx, (cur[i] < 16 ? '0' : '') + cur[i].toString(16).toUpperCase(), x + (cs - 5) / 2, y + cs / 2 + 2, ch ? '#f7b23f' : '#93a6c0', { align: 'center', size: 11, mono: true });
      }

      // مسار الخطوات
      var sx = gx + 4 * cs + 30, sy = gy;
      CU.label(ctx, api.t('خطوات الجولة', 'Round steps'), sx, sy - 18, '#93a6c0', { size: 11 });
      all.forEach(function (s, i) {
        var isCur = i === Math.min(all.length - 1, round * 4);
        var yy = sy + i * 13;
        if (yy > h - 24) return;
        CU.label(ctx, (i === 0 ? '● ' : '') + s.name, sx, yy, isCur ? '#f7b23f' : '#6b7f99', { size: 9.5, mono: true });
      });

      var changed = 0;
      for (i = 0; i < 16; i++) if (cur[i] !== input[i]) changed++;
      mRound.set(String(round));
      mSub.set(upto.name);
      mDiff.set(changed + ' / 16');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> عشر جولات من أربع خطوات بسيطة بتخلي كل بايت في الخرج معتمدًا على كل بايت في الدخل وكل بايت في المفتاح. مفيش خطوة واحدة صعبة — الصعوبة في التكوين.',
      '<b>Takeaway:</b> Ten rounds of four simple steps make every output byte depend on every input byte and every key byte. No single step is hard; the strength is in the composition.'));
    api.anim(function () { draw(); });
    draw();
  }
});
