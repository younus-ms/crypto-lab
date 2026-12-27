LAB.define({
  id: 'drbg-state', num: 61, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 8h6M5 16h6M13 8h6M13 16h6"/><path d="M11 8l2 8M13 8l-2 8"/></svg>',
  title: { ar: 'حالة المولّد: تقدّم ومفيش رجوع', en: 'Generator state: forward only' },
  subtitle: { ar: 'العشوائية والـnonce', en: 'Randomness & nonces' },
  card: { ar: 'لو المهاجم قبض على الحالة الآن، يقدر يعرف اللي جاي — بس مش اللي فات.', en: 'If an attacker seizes the state now they can learn what comes next, but not what came before.' },
  fact: {
    ar: 'المولّد التشفيري (HMAC-DRBG، NIST SP 800-90A) بيحتفظ بحالتين: K وV. كل طلب مخرج بيعمل تحديث للحالتين بـHMAC: K = HMAC(K, V ‖ 0x00 ‖ seed) وV = HMAC(K, V). الخطوة دي أحادية الاتجاه، فالحالة الجديدة ما بتوصّلش للحالة القديمة. النتيجة: تسريب الحالة بيكشف المخرجات الجاية (لحد ما تتغذّى من مصدر عشوائية جديد)، لكن مش المفاتيح اللي اتولّدت قبل كده — دي خاصية اسمها «مقاومة الرجوع» (backtracking resistance).',
    en: 'A cryptographic generator (HMAC-DRBG, NIST SP 800-90A) keeps two values, K and V. Every output request runs an update: K ← HMAC(K, V‖0x00‖seed), V ← HMAC(K, V), then V ← HMAC(K, V). That step is one-way, so the new state does not lead back to the old one. The result: leaking the state reveals future outputs (until fresh entropy is mixed in) but not keys generated earlier, a property called backtracking resistance.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «ولّد ٣ مفاتيح»، بعدين «حاول ترجع للمفتاح الأول من الحالة الحالية» — المحطة بتحسب الحالة الحالية وتحاول، والمخرج مختلف.',
    en: '<b>Try this:</b> generate three keys, then “try to get the first key back from the current state”: the station takes the current state and tries, and the output differs.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-90A Rev.1 §10.1.2 (HMAC-DRBG)', url: 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var K = null, V = null, keys = [], attempt = null, step = 0;

    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mKeys = api.metric({ label: { ar: 'مفاتيح مولّدة', en: 'Keys issued' } });

    function reset() {
      K = CR.zeros(32); V = CR.zeros(32);
      V = V.map(function () { return 1; });
      keys = []; attempt = null; step = 0;
      var seed = CR.utf8('entropy-from-getrandom-32B');
      update(seed);
      draw();
    }
    function hmac(key, data) { return CR.hmac(key, data); }
    function update(seed) {
      var s = seed || [];
      K = hmac(K, V.concat([0], s));
      V = hmac(K, V);
      if (s.length) {
        K = hmac(K, V.concat([1], s));
        V = hmac(K, V);
      }
    }
    function generate() {
      V = hmac(K, V);
      var out = V.slice();
      update(null);
      return out;
    }

    api.ui.button(api.panel, { label: { ar: 'ولّد مفتاحًا', en: 'Generate a key' }, primary: true, onclick: function () { keys.push(generate()); step++; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'حاول ترجع للمفتاح الأول', en: 'Try to get key #1 back' }, onclick: function () { backtrack(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر مع بذرة جديدة', en: 'Reset with new entropy' }, onclick: reset });
    CU.note(api.panel, api.t(
      '<b>النتيجة:</b> الحالة الحالية بتدّي مخرجات جديدة، مش القديمة. عشان كده المولّد بيتغذّى من مصدر عشوائية جديد بعد فترة — عشان حتى المخرجات الجاية ما تبقاش معروفة للأبد.',
      '<b>The point:</b> the current state yields new output, not the old. That is also why a generator reseeds from fresh entropy periodically, so even future output does not stay known forever.'));

    function backtrack() {
      if (!keys.length) return;
      // بنعيد توليد مخرج من الحالة الحالية ونقارنه بالمفتاح الأول
      var probe = generate();
      attempt = { probe: probe, same: CR.hex(probe) === CR.hex(keys[0]) };
      step++;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('الحالة الحالية (K، V) — ٦٤ بايت', 'current state (K, V), 64 bytes'), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, K.slice(0, 12), { cw: 24, ch: 15, cols: 12, size: 8, color: '#a78bfa' });
      CU.hexGrid(ctx, x, y + 30, V.slice(0, 12), { cw: 24, ch: 15, cols: 12, size: 8, color: '#37d6c2' });

      y += 62;
      CU.label(ctx, api.t('المفاتيح المولّدة قبل كده', 'keys issued before now'), x, y, '#93a6c0', { size: 10 });
      if (!keys.length) CU.label(ctx, api.t('مفيش', 'none'), x + 6, y + 18, '#6b7f99', { size: 9.5 });
      keys.forEach(function (k, i) {
        CU.label(ctx, '#' + (i + 1) + '  \u202A' + CR.hex(k).slice(0, 32) + '…\u202C', x + 6, y + 18 + i * 17, '#5bd97a', { size: 9, mono: true });
      });

      y += 18 + Math.max(1, keys.length) * 17 + 20;
      if (attempt) {
        var col = attempt.same ? '#ef6472' : '#5bd97a';
        CU.box(ctx, x, y, Math.min(430, w - 60), 46, col + '18', col + '55', 7);
        CU.label(ctx, attempt.same
          ? api.t('رجعت للمفتاح الأول — المولّد مكسور', 'key #1 came back — the generator is broken')
          : api.t('مخرج مختلف تمامًا — الرجوع مستحيل', 'a completely different output — going back is impossible'),
          x + 14, y + 20, col, { size: 10.5 });
        CU.label(ctx, '\u202A' + CR.hex(attempt.probe).slice(0, 32) + '…\u202C', x + 14, y + 37, '#93a6c0', { size: 8.5, mono: true });
      } else {
        CU.label(ctx, api.t('جرّب «حاول ترجع للمفتاح الأول» بعد ما تولّد', 'try “get key #1 back” after generating'), x + 6, y, '#6b7f99', { size: 9.5 });
      }

      mStep.set(String(step));
      mKeys.set(String(keys.length));
      mKeys.tone('#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المولّد التشفيري بيمشي لقدام بس. الحالة الحالية مش بتفتح الماضي، وده اللي بيحمي المفاتيح القديمة لو الجهاز اتخترق.',
      '<b>Takeaway:</b> a cryptographic generator only moves forward. The current state does not open the past, which is what protects older keys if a machine is compromised.'));
    api.anim(function () { draw(); });
    reset();
  }
});
