LAB.define({
  id: 'pbkdf2', num: 55, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3v5M12 16v5M5 12H3M21 12h-2"/><circle cx="12" cy="12" r="4"/></svg>',
  title: { ar: 'PBKDF2: بطء متعمّد', en: 'PBKDF2: deliberate slowness' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'تكرار HMAC آلاف المرات، والنتيجة النهائية بس هي اللي بتتخزّن. كل تكرار بيقصّر نفس المحاولة.', en: 'HMAC repeated thousands of times; only the final value is stored. Every extra iteration shortens every guess.' },
  fact: {
    ar: 'PBKDF2-HMAC-SHA256: U1 = HMAC(سرّ، مِلح ‖ INT(i))، وU(j) = HMAC(سرّ، U(j−1))، والنتيجة XOR لكل U من 1 لـc. المتسرب من قاعدة البيانات هو المِلح والعدّاد والنتيجة — والسرّ مش موجود. المهاجم لازم يعيد الشغل كله لكل كلمة مرور في القائمة، مرة لكل مستخدم (المِلح بيمنع الجدول الواحد يخدم الكل). التوصية الحالية NIST SP 800-63B: 600,000 تكرار لـSHA-256.',
    en: 'PBKDF2-HMAC-SHA256: U1 = HMAC(secret, salt ‖ INT(i)), U(j) = HMAC(secret, U(j−1)), and the result is the XOR of U1..Uc. What leaks from a database is the salt, the counter and the result; the secret is not there. An attacker must redo the whole thing for every password in a wordlist, once per user, because the salt stops one table from serving everyone. Current NIST SP 800-63B guidance: 600,000 iterations for SHA-256.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك التكرارات من ١٠٠ لـ٥٠٠٠ وشوف الزمن الحقيقي وهو بيقيس في المتصفح. بعدين غيّر المِلح حرف — نفس كلمة السر، نتيجة مختلفة.',
    en: '<b>Try this:</b> move iterations from 100 to 5000 and watch the real measured time in the browser. Then change one character of the salt: same password, different result.'
  },
  schematic: false,
  source: { label: 'RFC 8018 §5.2 (PBKDF2); NIST SP 800-63B §5.1.1.2', url: 'https://www.rfc-editor.org/rfc/rfc8018' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var pw = 'correct horse', salt = 'r4nd0m-salt-16b', iters = 600;
    var measured = 0, curve = [];

    var mOut = api.metric({ label: { ar: 'الناتج المخزّن', en: 'Stored output' } });
    var mTime = api.metric({ label: { ar: 'زمن القياس', en: 'Measured time' } });
    var mPer = api.metric({ label: { ar: 'لكل محاولة', en: 'Per guess' } });

    api.ui.text(api.panel, { label: { ar: 'كلمة المرور', en: 'Password' }, value: pw, maxLength: 24, oninput: function (v) { pw = v; run(); } });
    api.ui.text(api.panel, { label: { ar: 'المِلح (عشوائي، لكل مستخدم)', en: 'Salt (random, per user)' }, value: salt, maxLength: 24, oninput: function (v) { salt = v; run(); } });
    api.ui.slider(api.panel, { label: { ar: 'التكرارات', en: 'Iterations' }, min: 100, max: 8000, step: 100, value: iters, format: function (v) { return v.toLocaleString('en-US'); }, oninput: function (v) { iters = v; run(); } });
    CU.note(api.panel, api.t(
      '<b>الحد اللي بيتقال:</b> PBKDF2 مقاوم للـGPU بس مش للـASIC — كل تكرار رخيص ومتوازي. عشان كده scrypt وArgon2 بيستهلكوا ذاكرة (المحطتين الجايين).',
      '<b>The catch:</b> PBKDF2 resists GPUs but not ASICs, since every iteration is cheap and parallel. That is why scrypt and Argon2 consume memory (next two stations).'));

    function run() {
      var t0 = performance.now();
      var out = CR.pbkdf2(CR.utf8(pw), CR.utf8(salt), iters, 32);
      lastOut = out;
      var dt = performance.now() - t0;
      measured = dt;
      curve.push({ n: iters, ms: dt });
      if (curve.length > 40) curve.shift();
      draw(out);
    }

    var lastOut = null;
    function draw(out) {
      out = out || lastOut || [];
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('السجل المخزّن في قاعدة البيانات:', 'the record stored in the database:'), x0, y, '#93a6c0', { size: 10 });
      y += 14;
      CU.box(ctx, x0, y, Math.min(430, w - 60), 58, '#0d1524', '#1c2740', 7);
      CU.label(ctx, 'pbkdf2-sha256$' + iters + '$' + salt, x0 + 12, y + 18, '#a78bfa', { size: 9.5, mono: true });
      CU.label(ctx, '\u202A' + CR.hex(out) + '\u202C', x0 + 12, y + 38, '#5bd97a', { size: 9.5, mono: true });
      CU.label(ctx, api.t('السرّ مش موجود — ده اللي بيتسرب لو القاعدة اتفتحت', 'the secret is not here, this is what leaks if the database opens'), x0 + 12, y + 52, '#6b7f99', { size: 8.5 });

      y += 76;
      CU.label(ctx, api.t('التكرار مقابل الزمن المقيس', 'iterations vs measured time'), x0, y, '#93a6c0', { size: 10 });
      y += 10;
      var gw = Math.min(430, w - 60), gh = 90;
      CU.box(ctx, x0, y, gw, gh, '#070d18', '#1c2740', 6);
      ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.6; ctx.beginPath();
      var maxN = 8000, maxMs = 40;
      curve.forEach(function (p, i) {
        var px = x0 + 8 + (p.n / maxN) * (gw - 16);
        var py = y + gh - 8 - Math.min(1, p.ms / maxMs) * (gh - 16);
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      });
      ctx.stroke();
      ctx.fillStyle = '#37d6c2';
      curve.slice(-1).forEach(function (p) {
        var px = x0 + 8 + (p.n / maxN) * (gw - 16);
        var py = y + gh - 8 - Math.min(1, p.ms / maxMs) * (gh - 16);
        ctx.beginPath(); ctx.arc(px, py, 3, 0, 6.284); ctx.fill();
      });

      y += gh + 22;
      var perGuess = measured / iters;
      CU.label(ctx, api.t('لكل تخمين في هجوم قاموس: ' + (perGuess).toFixed(4) + ' ms × كل كلمة × كل مستخدم',
        'per dictionary guess: ' + (perGuess).toFixed(4) + ' ms × every word × every user'), x0, y, '#f7b23f', { size: 10 });
      CU.label(ctx, api.t('التكرارات بتقصّر الهجوم بنسبة خطية — والملح بيمنع الجدول المشترك',
        'iterations cut the attack linearly; the salt prevents a shared table'), x0, y + 18, '#6b7f99', { size: 9.5 });

      mOut.set('\u202A' + CR.hex(out).slice(0, 10) + '…\u202C');
      mOut.tone('#5bd97a');
      mTime.set(measured.toFixed(1) + ' ms');
      mTime.tone('#37d6c2');
      mPer.set(perGuess.toFixed(4) + ' ms');
      mPer.tone('#f7b23f');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كلمة السر ما تتخزّنش أبدًا — يتخزّن ناتج بطيء ومملّح. البطء هو اللي بيشتري الوقت لما القاعدة تتسرب.',
      '<b>Takeaway:</b> a password is never stored, only a slow, salted result. The slowness buys time when the database leaks.'));
    // نقاط بداية: قياس حقيقي لتكرارات مختلفة عشان المنحنى يبان من أول لحظة
    [100, 250, 600, 1200].forEach(function (n) {
      var t0 = performance.now();
      CR.pbkdf2(CR.utf8(pw), CR.utf8(salt), n, 32);
      curve.push({ n: n, ms: performance.now() - t0 });
    });
    api.anim(function () { draw(lastOut); });
    run();
  }
});
