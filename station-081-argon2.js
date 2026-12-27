LAB.define({
  id: 'argon2', num: 81, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h1M8 17h1"/></svg>',
  title: { ar: 'Argon2: التكلفة في الذاكرة مش في الوقت', en: 'Argon2: the cost lives in memory, not just time' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'PBKDF2 بيستهلك وقت، scrypt بيستهلك ذاكرة، Argon2id بيستهلك الاتنين وبيوزّعهم على أنوية. قِس التلاتة على جهازك.', en: 'PBKDF2 spends time, scrypt spends memory, Argon2id spends both and spreads them across cores. Measure all three on your own device.' },
  fact: {
    ar: 'كلمات السر محتاجة دالة بطيئة ومكلّفة. PBKDF2 بيزوّد التكرار (600 ألف تكرار توصية OWASP لـSHA-256)، scrypt بيخلّي كل محاولة تحتاج ذاكرة (N=2^17، r=8، p=1)، وArgon2id بيخلط الاتنين: ذاكرة 19 ميجا على الأقل وt=2 وp=1 كحد أدنى في توصية OWASP. الفرق العملي إن كروت الجرافيكس عندها آلاف الأنوية وذاكرة محدودة لكل نواة، فالتكلفة المبنية على الذاكرة بتقلل مكسب المهاجم. المحطة دي بتشغّل التلاتة فعليًا في المتصفح وتقيس الزمن على جهازك — الأرقام هنا أقل من مكتبات C المحسّنة (تصغير معلن في المحطة وفي SOURCES.md)، والمهم هو النسبة بينهم ومعاملات الذاكرة.',
    en: 'Passwords need a slow, expensive function. PBKDF2 raises the iteration count (OWASP suggests 600k for SHA-256), scrypt makes every attempt need memory (N=2^17, r=8, p=1), and Argon2id mixes both: at least 19 MiB with t=2 and p=1 as the OWASP minimum. The practical point is that GPUs have thousands of cores but limited memory per core, so memory-based cost cuts the attacker\'s advantage. This station runs all three in the browser and measures them on your device — the numbers are slower than optimised C libraries (a reduction stated here and in SOURCES.md); what matters is the ratio and the memory parameters.'
  },
  tryThis: { ar: '<b>جرّب:</b> قِس بالمستوى الخفيف بعدين القوي، وشوف Argon2id بيرفع الذاكرة مش الوقت بس. وبص على الأرقام: الزمن اللي بتدفعه مرة، المهاجم بيدفعه لكل تخمين.', en: '<b>Try this:</b> measure at the light level then the strong one, and watch Argon2id raise memory, not only time. Look at the numbers: the delay you pay once, an attacker pays per guess.' },
  schematic: false,
  source: { label: 'RFC 9106 (Argon2); RFC 7914 (scrypt); RFC 8018 (PBKDF2); OWASP Password Storage Cheat Sheet', url: 'https://www.rfc-editor.org/rfc/rfc9106' },

  init: function (api) {
    var st = api.stage({ ratio: 0.40 });
    var PW = 'correct horse battery staple', SALT = 'instinct-lab-salt';
    var level = 1; // 0 خفيف، 1 متوسط، 2 قوي
    var res = { pbkdf2: null, scrypt: null, argon2: null };

    var mP = api.metric({ label: { ar: 'PBKDF2', en: 'PBKDF2' } });
    var mS = api.metric({ label: { ar: 'scrypt', en: 'scrypt' } });
    var mA = api.metric({ label: { ar: 'Argon2id', en: 'Argon2id' } });

    var PARAMS = [
      { pb: 50000, sc: 14, ar: [8192, 2, 1], label: { ar: 'خفيف', en: 'light' } },
      { pb: 200000, sc: 15, ar: [19456, 2, 1], label: { ar: 'متوسط', en: 'medium' } },
      { pb: 600000, sc: 16, ar: [32768, 3, 1], label: { ar: 'قوي (OWASP)', en: 'strong (OWASP)' } }
    ];

    function now() { return (self.performance && performance.now) ? performance.now() : Date.now(); }
    // تنسيق الزمن: أقل من ٠٫١ مللي ثانية يعني الساعة مش بتتحرك (متصفح بلا واجهة)
    function fmtMs(ms) { return ms < 0.1 ? '<0.1 ms' : ms.toFixed(1) + ' ms'; }

    function run() {
      var p = PARAMS[level], t0, t1;
      // PBKDF2-SHA256: تكلفة زمنية بحتة
      t0 = now();
      var k1 = CR.pbkdf2(CR.utf8(PW), CR.utf8(SALT), p.pb, 32, CR.sha256);
      t1 = now();
      res.pbkdf2 = { ms: t1 - t0, key: CR.hex(k1).slice(0, 16), mem: 0, note: p.pb + ' ' + api.t('تكرار', 'iterations') };
      // scrypt: ذاكرة 128·N·r بايت
      t0 = now();
      var k2 = CR.scrypt(CR.utf8(PW), CR.utf8(SALT), Math.pow(2, p.sc), 8, 1, 32);
      t1 = now();
      res.scrypt = { ms: t1 - t0, key: CR.hex(k2).slice(0, 16), mem: Math.round(128 * Math.pow(2, p.sc) * 8 / 1048576), note: 'N=2^' + p.sc + ' r=8 p=1' };
      // Argon2id: ذاكرة + جولات + توازي
      t0 = now();
      var k3 = CR.argon2id(CR.utf8(PW), CR.utf8(SALT), p.ar[0], p.ar[1], p.ar[2], 32);
      t1 = now();
      res.argon2 = { ms: t1 - t0, key: CR.hex(k3).slice(0, 16), mem: Math.round(p.ar[0] / 1024), note: 'm=' + p.ar[0] + 'KiB t=' + p.ar[1] + ' p=' + p.ar[2] };
      draw();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'المستوى', en: 'Level' }, value: '1',
      options: PARAMS.map(function (p, i) { return { value: String(i), label: p.label }; }),
      onchange: function (v) { level = parseInt(v, 10); run(); }
    });
    api.ui.button(api.panel, { label: { ar: 'قِس تاني', en: 'Measure again' }, primary: true, onclick: run });
    CU.note(api.panel, api.t(
      '<b>اقرأ الأرقام صح:</b> الزمن ده على جهازك في المتصفح. المهاجم بيدفع نفس التكلفة لكل تخمين، ولو بيستخدم GPU فمكسبه محدود بالذاكرة مش بالأنوية.',
      '<b>Read the numbers right:</b> these are your device in a browser. An attacker pays the same cost per guess, and on a GPU the gain is limited by memory, not by core count.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      CU.label(ctx, api.t('نفس كلمة السر ونفس الملح، تلات دوال:', 'same password and salt, three functions:'), x, y, '#93a6c0', { size: 11 });
      y += 24;
      var rows = [
        { name: 'PBKDF2-SHA256', r: res.pbkdf2, col: '#f7b23f' },
        { name: 'scrypt', r: res.scrypt, col: '#37d6c2' },
        { name: 'Argon2id', r: res.argon2, col: '#9a8cf8' }
      ];
      var maxMs = 1;
      rows.forEach(function (row) { if (row.r) maxMs = Math.max(maxMs, row.r.ms); });
      var bwMax = Math.min(360, w - 2 * x - 320);
      rows.forEach(function (row, i) {
        var yy = y + i * 62;
        CU.label(ctx, row.name, x, yy, row.col, { size: 11 });
        if (!row.r) { CU.label(ctx, api.t('بيتحسب…', 'measuring…'), x + 130, yy, '#5d708c', { size: 10 }); return; }
        var bw = Math.max(6, (row.r.ms / maxMs) * bwMax);
        ctx.fillStyle = row.col; ctx.globalAlpha = 0.85;
        ctx.fillRect(x + 130, yy - 9, bw, 12);
        ctx.globalAlpha = 1;
        CU.label(ctx, fmtMs(row.r.ms), x + 130 + bw + 8, yy, '#e7eefc', { size: 11 });
        CU.label(ctx, row.r.note + '  ·  ' + api.t('ذاكرة ', 'memory ') + row.r.mem + ' MiB', x, yy + 18, '#8ea0bb', { size: 9 });
        CU.label(ctx, api.t('أول ١٦ حرف من المفتاح: ', 'first 16 hex of the key: ') + row.r.key, x, yy + 33, '#5d708c', { size: 9 });
      });
      y += rows.length * 62 + 8;
      CU.label(ctx, api.t('التكلفة على المهاجم = نفس الزمن × عدد التخمينات، ومحدودة بالذاكرة.', 'attacker cost = the same time × guesses, and capped by memory.'), x, y, '#f7b23f', { size: 10 });
      var frozen = res.pbkdf2 && res.scrypt && res.argon2 && (res.pbkdf2.ms + res.scrypt.ms + res.argon2.ms) < 1;
      if (frozen) CU.label(ctx, api.t('ساعة المتصفح مجمّدة هنا — القياس الحقيقي في متصفح عادي.', 'the browser clock is frozen here — real numbers appear in a normal browser.'), x, y + 16, '#8ea0bb', { size: 9 });
      mP.set(res.pbkdf2 ? fmtMs(res.pbkdf2.ms) : '—');
      mS.set(res.scrypt ? fmtMs(res.scrypt.ms) : '—');
      mA.set(res.argon2 ? fmtMs(res.argon2.ms) : '—');
    }

    api.setTakeaway(api.t(
      'الهدف مش «أبطأ» بس، الهدف إن كل تخمين يكلّف ذاكرة كمان. عشان كده Argon2id هو التوصية الحالية، وscrypt مقبول، وPBKDF2 للتوافق.',
      'The goal is not just "slower", it is that each guess costs memory too. That is why Argon2id is the current recommendation, scrypt is acceptable, and PBKDF2 is for compatibility.'));
    draw();
    setTimeout(run, 60);
    api.anim(function () { draw(); });
  }
});
