LAB.define({
  id: 'totp', num: 71, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="6" y="3" width="12" height="18" rx="2"/><path d="M10 18h4"/></svg>',
  title: { ar: 'الرموز المؤقتة: TOTP من جوّه', en: 'One-time codes: TOTP from the inside' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'رمز من ٦ أرقام = HMAC على عدّاد الوقت. السرّ مشترك، والعدّاد هو الساعة.', en: 'A six-digit code is an HMAC over a time counter. The secret is shared; the counter is the clock.' },
  fact: {
    ar: 'TOTP (RFC 6238): العدّاد = الوقت ÷ ٣٠ ثانية. الرمز = HOTP(سرّ، عدّاد): HMAC-SHA1 ثم اقتطاع ديناميكي — آخر nibble بيحدد مكان ٤ بايت، والنتيجة mod 10⁶. الخادم بيقبل نافذة ±خطوة لفرق الساعة. الرمز بيسرّب لو اتكتب في مكان غلط، وعمره ٣٠ ثانية — عشان كده أحسن من لا شيء وأضعف من مفتاح مقاوم للتصيّد (WebAuthn).',
    en: 'TOTP (RFC 6238): counter = time ÷ 30 seconds. Code = HOTP(secret, counter): HMAC-SHA1 then dynamic truncation, where the last nibble picks a byte offset, four bytes are taken and the result is reduced mod 10⁶. The server accepts a ±1 step window for clock drift. The code leaks if typed in the wrong place and lives 30 seconds, so it beats nothing and loses to a phishing-resistant key (WebAuthn).'
  },
  tryThis: { ar: '<b>جرّب:</b> حرّك الوقت — الرمز بيتغيّر كل ٣٠ ثانية. جرّب رمز من خطوة قديمة وشوف نافذة القبول.', en: '<b>Try this:</b> move the clock and the code changes every 30 seconds. Try a code from an older step and watch the acceptance window.' },
  schematic: false,
  source: { label: 'RFC 6238 (TOTP); RFC 4226 (HOTP)', url: 'https://www.rfc-editor.org/rfc/rfc6238' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var secret = CR.utf8('12345678901234567890');
    var offset = 0;              // إزاحة الوقت بالثواني للتجربة
    var testCode = '';

    var mCode = api.metric({ label: { ar: 'الرمز الحالي', en: 'Current code' } });
    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mLeft = api.metric({ label: { ar: 'الباقي', en: 'Left' } });

    // HOTP على SHA-1 مع الاقتطاع الديناميكي (RFC 4226 §5.3)
    function hotp(secret, counter, digits) {
      var c = [];
      for (var i = 7; i >= 0; i--) c.push(Math.floor(counter / Math.pow(256, i)) & 255);
      var h = CR.hmac(secret, c, CR.sha1);
      var off = h[h.length - 1] & 0x0f;
      var bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
      var s = String(bin % Math.pow(10, digits || 6));
      while (s.length < (digits || 6)) s = '0' + s;
      return s;
    }
    function nowStep() { return Math.floor((Date.now() / 1000 + offset) / 30); }

    api.ui.button(api.panel, { label: { ar: 'قدّم الوقت ٣٠ ثانية', en: 'Advance 30 seconds' }, primary: true, onclick: function () { offset += 30; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'اختبر رمزًا قديمًا', en: 'Test an old code' }, onclick: function () { testCode = hotp(secret, nowStep() - 2); draw(); } });
    CU.note(api.panel, api.t(
      '<b>السرّ مشترك</b> بين التطبيق والخادم، والعدّاد هو الوقت — مفيش اتصال بينهم وقت التوليد. عشان كده ساعة الجهاز مهمة، والنافذة ±خطوة بتغطي الفرق.',
      '<b>The secret is shared</b> between app and server, and the counter is the clock, with no connection at generation time. That is why the device clock matters, and the ±1 step window covers drift.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var step = nowStep();
      var code = hotp(secret, step);
      var left = 30 - ((Date.now() / 1000 + offset) % 30);
      var x = 26, y = 34;

      CU.label(ctx, api.t('العدّاد (خطوة ٣٠ ثانية)', 'counter (30 s step)'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + step + '\u202C', x + 6, y + 20, '#37d6c2', { size: 11, mono: true });

      y += 44;
      CU.label(ctx, api.t('الرمز', 'code'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + code.slice(0, 3) + ' ' + code.slice(3) + '\u202C', x + 6, y + 26, '#5bd97a', { size: 22, mono: true });

      y += 44;
      var gw = Math.min(430, w - 60);
      CU.box(ctx, x, y, gw, 8, '#16203a', '#1c2740', 4);
      ctx.fillStyle = '#37d6c2';
      ctx.fillRect(x + 1, y + 1, (gw - 2) * (left / 30), 6);
      CU.label(ctx, api.t('الباقي ' + left.toFixed(0) + ' ثانية', left.toFixed(0) + ' s left'), x, y + 24, '#6b7f99', { size: 9.5 });

      y += 44;
      if (testCode) {
        var okNow = testCode === hotp(secret, step);
        var okPrev = testCode === hotp(secret, step - 1);
        var okPrev2 = testCode === hotp(secret, step - 2);
        var accepted = okNow || okPrev;
        var col = accepted ? '#5bd97a' : '#ef6472';
        CU.box(ctx, x, y, Math.min(430, w - 60), 30, col + '18', col + '55', 7);
        CU.label(ctx, '\u202A' + testCode + '\u202C ' + (accepted
          ? api.t('مقبول (داخل النافذة)', 'accepted (inside the window)')
          : (okPrev2 ? api.t('مرفوض: خطوتين ورا', 'refused: two steps old') : api.t('مرفوض', 'refused'))),
          x + 14, y + 20, col, { size: 10 });
        y += 44;
      }
      CU.label(ctx, api.t('النافذة المقبولة: الخطوة الحالية والسابقة فقط', 'accepted window: the current step and the one before'), x, y, '#6b7f99', { size: 9.5 });

      mCode.set('\u202A' + code + '\u202C');
      mCode.tone('#5bd97a');
      mStep.set(String(step));
      mLeft.set(left.toFixed(0) + ' s');
      mLeft.tone(left < 5 ? '#ef6472' : '#37d6c2');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TOTP سرّ مشترك + عدّاد وقت. بيمنع إعادة استخدام رمز بعد ٣٠ ثانية، لكنه ما بيمنعش التصيّد — الرمز بيتكتب في أي مكان.',
      '<b>Takeaway:</b> TOTP is a shared secret plus a time counter. It stops a code being reused after 30 seconds, but not phishing: a code can be typed anywhere.'));
    api.anim(function () { draw(); });
    draw();
  }
});
