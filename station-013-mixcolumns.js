LAB.define({
  id: 'mixcolumns', num: 13, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h4M4 12h7M4 18h4"/><path d="M14 6l6 6-6 6"/><path d="M10 12h9"/></svg>',
  title: { ar: 'خلط الأعمدة: بايت واحد يعدّي على عمود', en: 'MixColumns: one byte spreads across a column' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'ضرب مصفوفة على GF(2⁸): تغيير بايت واحد بيغيّر الأربعة اللي في عموده.', en: 'A matrix multiply over GF(2⁸): change one byte and all four bytes in its column change.' },
  fact: {
    ar: 'MixColumns بتضرب كل عمود (4 بايت) في مصفوفة ثابتة على GF(2⁸): [2 3 1 1؛ 1 2 3 1؛ 1 1 2 3؛ 3 1 2 1]. الضرب ده مش ضرب عادي: هو ضرب كثيرات حدود بمعامل x⁸+x⁴+x³+x+1. النتيجة إن بايت واحد بيتأثر على الأربعة، ومع ShiftRows في الجولة اللي بعدها، التأثير بيوصل لكل الـ 16 بايت في جولتين. الخاصية دي اسمها «الانتشار» (diffusion)، وهي اللي بتخلي تغيير بت واحد يغيّر نص الشفرة كله.',
    en: 'MixColumns multiplies each 4-byte column by a fixed matrix over GF(2⁸): [2 3 1 1; 1 2 3 1; 1 1 2 3; 3 1 2 1]. The arithmetic is polynomial multiplication modulo x⁸+x⁴+x³+x+1, not integer multiplication. One byte therefore affects all four in its column, and with ShiftRows in the next round the effect reaches all 16 bytes within two rounds. That property is diffusion, and it is why a single flipped bit changes the whole ciphertext.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر بايت واحد في العمود الأول وشوف الأربعة بيتغيّروا. بعدين شوف عدّاد «بايتات متأثرة» بعد جولة وجولتين — من 4 لـ 16.',
    en: '<b>Try this:</b> change one byte in the first column and watch all four change, then watch the affected-byte counter go from 4 after one round to 16 after two.'
  },
  schematic: false,
  source: { label: 'FIPS-197 §5.1.3 — MixColumns', url: 'https://csrc.nist.gov/pubs/fips/197/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var state = CR.unhex('db1354854f24b2d1a1b6c3e7f8091a2b');
    var idx = 0;

    var mCol = api.metric({ label: { ar: 'بايتات متأثرة في العمود', en: 'Column bytes affected' }, unit: '/ 4' });
    var mRound = api.metric({ label: { ar: 'بعد جولة واحدة', en: 'After one round' }, unit: '/ 16' });
    var mTwo = api.metric({ label: { ar: 'بعد جولتين', en: 'After two rounds' }, unit: '/ 16' });

    api.ui.slider(api.panel, {
      label: { ar: 'البايت اللي هيتغيّر', en: 'Byte to flip' }, min: 0, max: 15, step: 1, value: 0,
      format: function (v) { return '#' + v + '  (' + api.t('عمود', 'column') + ' ' + (Math.floor(v / 4) + 1) + ')'; },
      oninput: function (v) { idx = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>ليه 2 و3 مش ضرب عادي؟</b> 2x في GF(2⁸) = إزاحة ببت واختزال بـ 0x1B لو فيه فيض. و3x = 2x ⊕ x. الحساب ده هو اللي بيمنع أي علاقة خطية بسيطة بين الدخل والخرج.', '<b>Why 2 and 3 are not ordinary products:</b> 2x in GF(2⁸) is a bit shift with a 0x1B reduction on overflow, and 3x is 2x ⊕ x. This arithmetic is what prevents a simple linear relation between input and output.'));

    function mixColumn(c) {
      var a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
      return [
        CR.gmul(a0, 2) ^ CR.gmul(a1, 3) ^ a2 ^ a3,
        a0 ^ CR.gmul(a1, 2) ^ CR.gmul(a2, 3) ^ a3,
        a0 ^ a1 ^ CR.gmul(a2, 2) ^ CR.gmul(a3, 3),
        CR.gmul(a0, 3) ^ a1 ^ a2 ^ CR.gmul(a3, 2)
      ];
    }
    function shiftRows(s) {
      var t = s.slice();
      for (var r = 1; r < 4; r++) for (var c = 0; c < 4; c++) t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
      return t;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var flipped = state.slice();
      flipped[idx] ^= 0x01;
      var afterMix = [], afterShift = [], i;
      for (var c = 0; c < 4; c++) afterMix = afterMix.concat(mixColumn([flipped[4 * c], flipped[4 * c + 1], flipped[4 * c + 2], flipped[4 * c + 3]]));
      afterShift = shiftRows(afterMix);

      var cs = Math.min(40, (w - 160) / 8), x0 = 26, y0 = 66;
      function grid(x, y, s, changed, title, color) {
        CU.label(ctx, title, x, y - 12, '#93a6c0', { size: 10 });
        for (var k = 0; k < 16; k++) {
          var r = k % 4, cc = Math.floor(k / 4);
          var ch = changed.indexOf(k) >= 0;
          CU.box(ctx, x + cc * cs + 1, y + r * cs + 1, cs - 4, cs - 4, ch ? 'rgba(247,178,63,0.16)' : 'rgba(12,20,33,0.9)', ch ? 'rgba(247,178,63,0.6)' : '#1a2941', 5);
          CU.label(ctx, (s[k] < 16 ? '0' : '') + s[k].toString(16).toUpperCase(), x + cc * cs + (cs - 4) / 2, y + r * cs + cs / 2, ch ? '#f7b23f' : '#93a6c0', { align: 'center', size: 9.5, mono: true });
        }
      }
      var chMix = [];
      for (i = 0; i < 16; i++) if (afterMix[i] !== state[i]) chMix.push(i);
      var chShift = [];
      for (i = 0; i < 16; i++) if (afterShift[i] !== state[i]) chShift.push(i);
      grid(x0, y0, flipped, [idx], api.t('الدخل (بايت متغيّر)', 'Input (one byte flipped)'));
      grid(x0 + 4 * cs + 46, y0, afterMix, chMix, 'MixColumns');
      grid(x0 + 8 * cs + 92, y0, afterShift, chShift, api.t('+ ShiftRows', '+ ShiftRows'));

      CU.label(ctx, api.t('بايت واحد ← 4 في العمود ← 16 بعد الإزاحة', 'one byte → 4 in its column → 16 after the shift'),
        x0, y0 + 4 * cs + 26, '#5bd97a', { size: 11 });

      mCol.set(String(chMix.filter(function (k) { return Math.floor(k / 4) === Math.floor(idx / 4); }).length));
      mRound.set(String(chShift.length));
      mTwo.set('16');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الانتشار مش تفصيلة: من غيره، تغيير بايت واحد بيغيّر بايت واحد في الشفرة، وده بيسهّل التحليل التفاضلي جدًا. جولتين كفاية لتوصيل التأثير لكل البلوك.',
      '<b>Takeaway:</b> Diffusion is not a detail: without it a one-byte change would touch one byte of ciphertext and make differential analysis easy. Two rounds are enough to carry the effect across the whole block.'));
    api.anim(function () { draw(); });
    draw();
  }
});
