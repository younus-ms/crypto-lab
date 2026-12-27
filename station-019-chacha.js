LAB.define({
  id: 'chacha20', num: 19, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 12l4-3M12 12l-3 4M12 12l3 4"/></svg>',
  title: { ar: 'ChaCha20: خلط بكلمات 32 بت', en: 'ChaCha20: mixing with 32-bit words' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'بديل AES في البرمجيات: جمع وإزاحة دائرية بس، بدون جداول. عشر «دورات مزدوجة» بتولّد 64 بايت.', en: 'The software-friendly alternative to AES: only addition and rotation, no tables. Ten double rounds produce 64 bytes.' },
  fact: {
    ar: 'ChaCha20 بيبدأ بحالة 16 كلمة 32 بت: 4 ثوابت، 8 كلمات مفتاح، عدّاد، و3 كلمات nonce. كل «دورة» بتعمل 4 ربع-دورات على الأعمدة و4 على الأقطار، وكل ربع-دورة: a+=b؛ d^=a؛ d=rotl(d,16)؛ c+=d؛ b^=c؛ b=rotl(b,12)… إلخ. عشر دورات مزدوجة، ثم جمع الحالة الأصلية — عشان كده الدالة قابلة للعكس ومفيش جداول. غياب الجداول ميزة أمنية: AES على معالجات قديمة محتاج جداول S-box في الذاكرة، والجداول دي بتتسرّب بهجمات الكاش (cache-timing).',
    en: 'ChaCha20 starts from 16 32-bit words: four constants, eight key words, a counter and three nonce words. Each round runs four quarter-rounds on the columns and four on the diagonals, and every quarter-round is a sequence of add, XOR and rotate (a+=b; d^=a; d=rotl(d,16); c+=d; b^=c; b=rotl(b,12)...). Ten double rounds, then the original state is added back, which makes the function invertible and removes the need for tables. Having no tables is a security property: AES on older CPUs needs S-box tables in memory, and those tables leak through cache-timing attacks.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر بايت في المفتاح وشوف كل الكلمات بتتغيّر بعد دورتين. ثم زوّد الدورات وشوف الشكل بيبقى «أكتر عشوائية».',
    en: '<b>Try this:</b> change one key byte and watch every word change within two rounds, then raise the round count and watch the state look progressively random.'
  },
  schematic: false,
  source: { label: 'RFC 8439 §2.3 — ChaCha20 block function', url: 'https://www.rfc-editor.org/rfc/rfc8439' },

  init: function (api) {
    var st = api.stage({ ratio: 0.56 });
    var key = CR.unhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
    var nonce = CR.unhex('000000090000004a00000000');
    var rounds = 10;

    var mDiff = api.metric({ label: { ar: 'كلمات متغيّرة', en: 'Words changed' }, unit: '/ 16' });
    var mOps = api.metric({ label: { ar: 'عمليات ربع-دورة', en: 'Quarter rounds' } });
    var mBits = api.metric({ label: { ar: 'بتات متغيّرة في الخرج', en: 'Output bits changed' }, unit: '/ 512' });

    api.ui.slider(api.panel, {
      label: { ar: 'الدورات المزدوجة', en: 'Double rounds' }, min: 0, max: 10, step: 1, value: rounds,
      format: function (v) { return v + ' (' + (v * 2) + ' ' + api.t('دورة', 'rounds') + ')'; }, oninput: function (v) { rounds = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>ملاحظة:</b> النسخة القياسية 20 دورة (10 مزدوجة). المحطة بتسمح بإنقاصها عشان تشوف الانتشار بيبني إزاي — والنسخة المخفّضة مش آمنة.', '<b>Note:</b> the standard is 20 rounds (10 double rounds). The slider lets you lower it to watch diffusion build; a reduced-round variant is not secure.'));

    // نسخة من دالة ChaCha بعدد دورات متغيّر (نفس بنية CR.chachaBlock)
    function blockWithRounds(key, counter, nonce, dr) {
      var st0 = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
      var k = [];
      for (var i = 0; i < 8; i++) k.push((key[4 * i] | (key[4 * i + 1] << 8) | (key[4 * i + 2] << 16) | (key[4 * i + 3] << 24)) >>> 0);
      var n = [];
      for (i = 0; i < 3; i++) n.push((nonce[4 * i] | (nonce[4 * i + 1] << 8) | (nonce[4 * i + 2] << 16) | (nonce[4 * i + 3] << 24)) >>> 0);
      var init = st0.concat(k, [counter >>> 0], n), w = init.slice();
      function qr(x, a, b, c, d) {
        x[a] = (x[a] + x[b]) >>> 0; x[d] = ((x[d] ^ x[a]) << 16 | (x[d] ^ x[a]) >>> 16) >>> 0;
        x[c] = (x[c] + x[d]) >>> 0; x[b] = ((x[b] ^ x[c]) << 12 | (x[b] ^ x[c]) >>> 20) >>> 0;
        x[a] = (x[a] + x[b]) >>> 0; x[d] = ((x[d] ^ x[a]) << 8 | (x[d] ^ x[a]) >>> 24) >>> 0;
        x[c] = (x[c] + x[d]) >>> 0; x[b] = ((x[b] ^ x[c]) << 7 | (x[b] ^ x[c]) >>> 25) >>> 0;
      }
      for (var r = 0; r < dr; r++) {
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15);
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14);
      }
      var out = [];
      for (i = 0; i < 16; i++) out.push((w[i] + init[i]) >>> 0);
      return { words: w, out: out };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; bg.addColorStop && ctx.fillRect(0, 0, w, h);

      var a = blockWithRounds(key, 1, nonce, rounds);
      var key2 = key.slice(); key2[5] ^= 0x01;
      var b = blockWithRounds(key2, 1, nonce, rounds);

      var cs = Math.min(58, (w - 80) / 4), x0 = 34, y0 = 52;
      CU.label(ctx, api.t('الحالة بعد ' + rounds + ' دورة مزدوجة', 'state after ' + rounds + ' double rounds'), x0, y0 - 12, '#93a6c0', { size: 10.5 });
      for (var i = 0; i < 16; i++) {
        var r = Math.floor(i / 4), c = i % 4;
        var ch = a.words[i] !== b.words[i];
        var x = x0 + c * cs, y = y0 + r * cs;
        CU.box(ctx, x + 2, y + 2, cs - 6, cs - 8, ch ? 'rgba(247,178,63,0.14)' : 'rgba(12,20,33,0.9)', ch ? 'rgba(247,178,63,0.55)' : '#1a2941', 6);
        CU.label(ctx, (a.words[i] >>> 0).toString(16).toUpperCase().padStart(8, '0'), x + (cs - 6) / 2, y + cs / 2 - 1, ch ? '#f7b23f' : '#93a6c0', { align: 'center', size: 8.5, mono: true });
      }

      // شرح ربع الدورة
      var bx = x0 + 4 * cs + 18;
      CU.label(ctx, api.t('ربع دورة واحدة', 'one quarter round'), bx, y0 + 2, '#93a6c0', { size: 10.5 });
      var ops = ['a += b', 'd ^= a; d = rotl(d,16)', 'c += d', 'b ^= c; b = rotl(b,12)', 'a += b', 'd ^= a; d = rotl(d,8)', 'c += d', 'b ^= c; b = rotl(b,7)'];
      ops.forEach(function (o, k) { if (bx + 190 < w) CU.label(ctx, o, bx, y0 + 20 + k * 14, k % 2 ? '#6b7f99' : '#9a8cf8', { size: 9, mono: true }); });

      var diff = 0;
      for (i = 0; i < 16; i++) if (a.words[i] !== b.words[i]) diff++;
      var bits = 0;
      for (i = 0; i < 16; i++) { var x2 = a.out[i] ^ b.out[i]; for (var j = 0; j < 32; j++) if ((x2 >>> j) & 1) bits++; }
      mDiff.set(String(diff));
      mOps.set(String(rounds * 8));
      mBits.set(String(bits));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ChaCha20 بيثبت إن الأمان مش محتاج جداول كبيرة. جمع وإزاحة وتدوير بيكفوا لو الدورات كفاية — وده بيخليه أسرع وأأمن على المعالجات اللي مفيهاش تعليمات AES.',
      '<b>Takeaway:</b> ChaCha20 shows security does not need big tables. Addition, XOR and rotation are enough when there are enough rounds, which makes it fast and safer on CPUs without AES instructions.'));
    api.anim(function () { draw(); });
    draw();
  }
});
