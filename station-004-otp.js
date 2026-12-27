LAB.define({
  id: 'otp-reuse', num: 4, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="18" height="6" rx="2"/><path d="M7 9V7M12 9V6M17 9V7"/></svg>',
  title: { ar: 'أُحادية الاستخدام: آمنة… لو استُخدمت مرة واحدة', en: 'One-time pad: safe only if used once' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'مفتاح عشوائي بطول الرسالة = سرّ مطلق. أعد استخدام نفس المفتاح مرة تانية، والشفرتين بيفضحوا بعض.', en: 'A random key as long as the message is perfect secrecy. Reuse that key once and the two ciphertexts expose each other.' },
  fact: {
    ar: 'الـ one-time pad: C = P ⊕ K بمفتاح عشوائي حقيقي بطول الرسالة، مستخدم مرة واحدة. لو استخدمت نفس المفتاح لرسالتين: C₁ ⊕ C₂ = P₁ ⊕ P₂ — المفتاح اختفى تمامًا، وده معناه إن عندك XOR بين نصين إنجليزيين. الحيلة إن المسافة (0x20) لما تت XOR مع حرف كبير (0x41–0x5A) بتطلع حرف صغير، فبتشوف الكلمات. المشكلة في التطبيق مش في النظرية: موسكو استخدمت نفس المفتاح لسنين، ومشروع VENONA كسر ملايين الحروف بده بالظبط.',
    en: 'A one-time pad is C = P ⊕ K with a truly random key as long as the message, used once. Reuse that key for two messages and C₁ ⊕ C₂ = P₁ ⊕ P₂: the key vanishes and you are left with the XOR of two English texts. A space (0x20) XORed with an uppercase letter (0x41–0x5A) yields a lowercase letter, so words become visible. The failure is operational: Soviet traffic reused pads for years and the VENONA project read millions of characters that way.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اسحب «بايتات مُعاد استخدامها» من صفر لآخر النص، وشوف الأسطر اللي تحت بتكشف الكلمات كل ما التكرار يزيد.',
    en: '<b>Try this:</b> drag “reused bytes” from zero to the whole message and watch the lines below reveal words as the reuse grows.'
  },
  schematic: false,
  source: { label: 'VENONA — one-time pad reuse (NSA declassified history)', url: 'https://www.nsa.gov/Helpful-Links/NSA-FOIA/Declassification-Transparency-Initiatives/Historical-Releases/Venona/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var P1 = 'ATTACK THE EASTERN GATE AT DAWN';
    var P2 = 'DEFEND THE RIVER BRIDGE UNTIL NOON';
    var b1 = CR.utf8(P1), b2 = CR.utf8(P2);
    var KEY = CR.utf8('THE QUICK BROWN FOX JUMPS OVER');
    var n = Math.min(b1.length, b2.length, KEY.length);
    var reused = Math.floor(n / 2);

    var mLeak = api.metric({ label: { ar: 'بايتات مُعاد استخدامها', en: 'Reused bytes' } });
    var mWords = api.metric({ label: { ar: 'كلمات ظاهرة', en: 'Words exposed' } });
    var mSafe = api.metric({ label: { ar: 'الحالة', en: 'Status' } });

    api.ui.slider(api.panel, {
      label: { ar: 'بايتات مُعاد استخدامها', en: 'Reused bytes' }, min: 0, max: n, step: 1, value: reused,
      format: function (v) { return v + ' / ' + n; }, oninput: function (v) { reused = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>الشرط الحقيقي:</b> عشوائية حقيقية + عدم تكرار + سرّية تامة للمفتاح. أي شرط بيتكسر، الأمان بيروح — وده اللي بيخلي الـ OTP نادر عمليًا.', '<b>The real conditions:</b> true randomness, no reuse, and the key kept secret. Break any one and the security is gone, which is why one-time pads are rare in practice.'));

    function xorAt(a, b, upto) {
      var out = [];
      for (var i = 0; i < upto; i++) out.push(a[i] ^ b[i]);
      return out;
    }
    function readable(bytes) {
      return bytes.map(function (x) { return (x >= 32 && x < 127) ? String.fromCharCode(x) : '·'; }).join('');
    }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var c1 = xorAt(b1, KEY, n), c2 = xorAt(b2, KEY, n);
      var x = xorAt(c1, c2, n);
      var changed = [];
      for (var i = 0; i < reused; i++) changed.push(i);

      var x0 = 20, y = 44, rowH = 46;
      var rows = [
        { t: api.t('الرسالة ١ (سرّية)', 'Message 1 (secret)'), bytes: b1.slice(0, n), col: '#eaf1fa' },
        { t: api.t('الرسالة ٢ (سرّية)', 'Message 2 (secret)'), bytes: b2.slice(0, n), col: '#eaf1fa' },
        { t: api.t('المفتاح K (مرة واحدة)', 'Key K (once)'), bytes: KEY.slice(0, n), col: '#9a8cf8' },
        { t: 'C1 = P1 ⊕ K', bytes: c1, col: '#37d6c2' },
        { t: 'C2 = P2 ⊕ K', bytes: c2, col: '#37d6c2' },
        { t: 'C1 ⊕ C2 = P1 ⊕ P2', bytes: x, col: '#ef6472' }
      ];
      rows.forEach(function (r, ri) {
        CU.label(ctx, r.t, x0, y + ri * rowH - 6, '#6b7f99', { size: 9.5 });
        CU.hexGrid(ctx, x0, y + ri * rowH, r.bytes, {
          cw: Math.min(22, (w - 40) / n), ch: 18, cols: n, size: 9, color: r.col,
          changed: ri >= 3 ? changed : [], changeColor: '#ef6472'
        });
        // تمثيل مقروء تحت كل صف مشفّر
        if (ri >= 3) {
          CU.label(ctx, readable(r.bytes.slice(0, 40)), x0, y + ri * rowH + 34, 'rgba(160,185,215,0.75)', { size: 9.5, mono: true });
        }
      });

      // كلمات مكشوفة: أي مقطع من X فيه حروف عادية
      var exposed = readable(x.slice(0, reused));
      var words = exposed.split(/[^A-Za-z]+/).filter(function (t) { return t.length >= 3; });
      CU.label(ctx, api.t('المكشوف: ' + (words.join(' ') || 'لا شيء'), 'Exposed: ' + (words.join(' ') || 'nothing')),
        x0, h - 18, words.length ? '#ef6472' : '#5bd97a', { size: 11.5 });

      mLeak.set(reused + ' / ' + n);
      mWords.set(String(words.length));
      mSafe.set(reused === 0 ? api.t('سليم', 'safe') : api.t('مخترق', 'broken'));
      mSafe.tone(reused === 0 ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرّ المطلق بتاع الـ OTP شرطه عدم التكرار. المفتاح المستخدم مرتين بيحول المشكلة من «كسر مفتاح» إلى «قراءة نصين متداخلين» — وهي مسألة أسهل بكتير.',
      '<b>Takeaway:</b> The pad’s absolute secrecy depends on never reusing it. A reused key turns the problem from “break the key” into “read two overlapping texts”, which is far easier.'));
    api.anim(function () { draw(); });
    draw();
  }
});
