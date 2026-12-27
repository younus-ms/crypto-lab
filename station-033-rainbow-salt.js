LAB.define({
  id: 'rainbow-salt', num: 33, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18a8 8 0 0116 0"/><path d="M8 18a4 4 0 018 0"/><path d="M3 21h18"/></svg>',
  title: { ar: 'جدول التجزئة الجاهز مقابل الملح', en: 'A precomputed table versus salt' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'جدول واحد بيكسر كل كلمات السر المتشابهة. الملح بيخلّي كل مستخدم يحتاج جدول لوحده.', en: 'One table cracks every shared password. A salt forces one table per user.' },
  fact: {
    ar: 'المهاجم بيحسب مسبقًا هاش كل كلمة سر محتملة مرة واحدة (جدول بحث، أو سلسلة سلاسل زي rainbow table اللي بتوفّر ذاكرة على حساب وقت). الهاش بدون ملح بيعتمد على كلمة السر لوحدها: مستخدمين كتير بنفس كلمة السر = نفس الهاش = كسر واحد للكل. الملح قيمة عشوائية فريدة لكل مستخدم بتتخزن مع الهاش، فالهاش = H(ملح ‖ كلمة السر). الجدول الجاهز بقى بلا قيمة، والمهاجم لازم يبني جدول جديد لكل مستخدم — والتكلفة بتضرب في عدد المستخدمين. الملح مش سرّ، ومش محتاج يبقى طويل: 16 بايت عشوائية كافية.',
    en: 'An attacker precomputes the hash of every likely password once (a lookup table, or chained chains as in rainbow tables, which trade memory for time). An unsalted hash depends on the password alone: many users with the same password share a hash, so one crack opens all of them. A salt is a unique random value stored beside the hash, so the hash is H(salt ‖ password). The precomputed table becomes worthless, and the attacker must build a fresh table per user: the cost multiplies by the number of users. A salt is not a secret and need not be long: 16 random bytes is enough.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد عدد المستخدمين وشوف شغل المهاجم بيتضاعف مع الملح ويفضل ثابت من غيره. اضغط «ابنِ الجدول» تاني: الوقت المقاس بيتغيّر، النتيجة لأ.',
    en: '<b>Try this:</b> raise the user count and watch the attacker’s work multiply with salts while it stays flat without them. Press “Build the table” again: the measured time moves, the conclusion does not.'
  },
  schematic: false,
  source: { label: 'OWASP Password Storage Cheat Sheet; NIST SP 800-132 §5 (salts)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html' },

  init: function (api) {
    var st = api.stage({ ratio: 0.38 });
    var SPACE = 10000;                       // 4 أرقام: 0000–9999
    var users = 3;
    var table = null, buildMs = 0;
    var target = String(Math.floor(Math.random() * SPACE)).padStart(4, '0');
    var targetHash = CR.sha256(CR.utf8(target));

    var mBuild = api.metric({ label: { ar: 'بناء جدول واحد', en: 'One table build' } });
    var mTotal = api.metric({ label: { ar: 'شغل المهاجم الكلي', en: 'Attacker work total' } });
    var mFound = api.metric({ label: { ar: 'كلمة السر', en: 'Password' } });

    // بناء جدول: هاش كل كلمة سر في الفضاء مرة واحدة، وتخزينها في خريطة
    function buildTable() {
      var t0 = performance.now();
      var map = {};
      for (var i = 0; i < SPACE; i++) {
        var pin = String(i).padStart(4, '0');
        map[CR.hex(CR.sha256(CR.utf8(pin)))] = pin;
      }
      buildMs = performance.now() - t0;
      return map;
    }
    api.ui.slider(api.panel, {
      label: { ar: 'عدد المستخدمين', en: 'Number of users' }, min: 1, max: 50, step: 1, value: users,
      oninput: function (v) { users = v; draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'ابنِ الجدول واكسر', en: 'Build the table and crack' }, onclick: function () { table = buildTable(); draw(); } });
    CU.note(api.panel, api.t(
      '<b>ملاحظة:</b> الملح مش بديل عن البطء. لازم الاتنين: ملح (يمنع الجداول الجاهزة) + دالة بطيئة مقصودة زي Argon2id (تخلي كل تخمين غالي). المحطات 55–57 بتقيس التكلفة دي.',
      '<b>Note:</b> a salt is no substitute for slowness. You need both: a salt (kills precomputed tables) and a deliberately slow function like Argon2id (makes each guess expensive). Stations 55–57 measure that cost.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      if (!table) { table = buildTable(); }

      var found = table[CR.hex(targetHash)] || '—';
      var oneMs = buildMs, totalMs = buildMs * users;
      var x0 = 34, bw = Math.min(180, (w - 120) / 2), by = 90;

      CU.label(ctx, api.t('هاش كلمة السر المستهدفة', 'target password hash'), x0, 30, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + CR.hex(targetHash).slice(0, 40) + '\u202C', x0, 48, '#eaf1fa', { size: 11, mono: true });
      CU.label(ctx, api.t('الفضاء: 10,000 كلمة سر محتملة (4 أرقام)', 'space: 10,000 likely passwords (4 digits)'), x0, 66, '#6b7f99', { size: 10 });

      // عمودان: بدون ملح / مع ملح
      var maxBars = Math.max(1, users);
      CU.bar(ctx, x0, by, bw, 18, 1 / users, '#5bd97a');
      CU.label(ctx, api.t('بدون ملح: جدول واحد', 'no salt: one table'), x0, by + 34, '#5bd97a', { size: 10.5 });
      CU.label(ctx, api.t('يكسر ' + users + ' مستخدم', 'cracks ' + users + ' users'), x0, by + 50, '#93a6c0', { size: 10 });

      var x1 = x0 + bw + 40;
      CU.bar(ctx, x1, by, bw, 18, 1, '#37d6c2');
      CU.label(ctx, api.t('مع ملح: ' + users + ' جدول', 'with salt: ' + users + ' tables'), x1, by + 34, '#37d6c2', { size: 10.5 });
      CU.label(ctx, api.t('الشغل × ' + users, 'work × ' + users), x1, by + 50, '#93a6c0', { size: 10 });

      // شبكة صغيرة بتوضح تكرار الشغل
      var gy = by + 76, cols = 25, cell = Math.min(9, (w - 80) / cols);
      for (var u = 0; u < users; u++) {
        for (var c = 0; c < cols; c++) {
          ctx.fillStyle = u === 0 ? 'rgba(91,217,122,0.55)' : 'rgba(55,214,194,0.35)';
          ctx.fillRect(x0 + c * (cell + 1), gy + u * (cell + 1), cell, cell);
        }
      }
      CU.label(ctx, api.t('كل صف = جدول لازم يتبني من الأول', 'each row = a table that must be rebuilt'), x0, gy + users * (cell + 1) + 14, '#6b7f99', { size: 10 });

      mBuild.set(oneMs.toFixed(0) + ' ms');
      mTotal.set(totalMs < 1000 ? totalMs.toFixed(0) + ' ms' : (totalMs / 1000).toFixed(1) + ' s');
      mFound.set(found);
      mFound.tone('#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الهاش بدون ملح بيشارك الكسر بين كل المستخدمين. الملح بيحوّل الكسر من «مرة واحدة للجميع» لـ«مرة لكل مستخدم» — وبطء الدالة بيخلي «مرة» دي غالية.',
      '<b>Takeaway:</b> an unsalted hash shares one crack among all users. A salt turns “once for everyone” into “once per user”, and a slow function makes that once expensive.'));
    api.anim(function () { draw(); });
    draw();
  }
});
