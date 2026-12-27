LAB.define({
  id: 'hotp', num: 83, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="6" y="3" width="12" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h3"/></svg>',
  title: { ar: 'HOTP: عدّاد، مش ساعة', en: 'HOTP: a counter, not a clock' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'الرمز = HMAC(سرّ، عدّاد) مقتطع لستة أرقام. الطرفان لازم يفضلوا متزامنين على العدّاد، والفرق بينهم هو المشكلة.', en: 'The code is HMAC(secret, counter) truncated to six digits. Both sides must stay in step on the counter, and drift is the whole problem.' },
  fact: {
    ar: 'HOTP (RFC 4226) هو أصل TOTP: الرمز = اقتطاع ديناميكي لـHMAC-SHA1(سرّ، عدّاد ٨ بايت) لستة أرقام. الاقتطاع: آخر بايت بيحدد الإزاحة، وبعدين ٤ بايت بيهمّلوا البت الأعلى، والباقي % 10⁶. الفرق عن TOTP إن العدّاد رقم مش وقت: كل تسجيل دخول بيزوّد العدّاد، فلو المستخدم ضغط مرتين أو الرسالة ضاعت، العميل والسيرفر بيتفرقوا. الحل نافذة تحقق: السيرفر بيجرّب s، s+1، s+2، ولو لقى تطابق بيرجّع العدّاد للأمام (resync). الرمز نفسه بيتكرر لو العدّاد رجع، والنافذة الكبيرة بتوسّع هامش التخمين. المحطة دي بتنفّذ RFC 4226 حقيقي بـHMAC-SHA1 وتتحقق من متجهات الاختبار العشرة المنشورة في المعيار.',
    en: 'HOTP (RFC 4226) is the ancestor of TOTP: the code is a dynamic truncation of HMAC-SHA1(secret, 8-byte counter) to six digits. Truncation: the last byte picks the offset, four bytes there form a 31-bit number, and the result is taken mod 10⁶. The difference from TOTP is that the counter is a number, not a clock: every login advances it, so a double press or a lost message leaves client and server apart. The fix is a verification window: the server tries s, s+1, s+2 and on a match moves its counter forward (resync). The code itself repeats if the counter goes back, and a wide window widens the guesser\'s margin. This station implements real RFC 4226 with HMAC-SHA1 and checks the ten published test vectors from the standard.'
  },
  tryThis: { ar: '<b>جرّب:</b> ولّد رمز وسجّل دخول. بعدين «ضيّع رمز» كذا مرة وشوف السيرفر بيقبل ضمن النافذة، وبعدها بيقف. وسّع النافذة وشوف هامش التخمين بيكبر.', en: '<b>Try this:</b> generate a code and log in. Then drop a few codes and watch the server accept inside its window and stop beyond it. Widen the window and the guessing margin grows.' },
  schematic: false,
  source: { label: 'RFC 4226 (HOTP); RFC 6238 (TOTP)', url: 'https://www.rfc-editor.org/rfc/rfc4226' },

  init: function (api) {
    var st = api.stage({ ratio: 0.34 });
    var KEY = CR.utf8('12345678901234567890');
    var clientCtr = 0, serverCtr = 0, window = 1, log = [], lastCode = null, replayBlocked = false;

    var mClient = api.metric({ label: { ar: 'عدّاد العميل', en: 'Client counter' } });
    var mServer = api.metric({ label: { ar: 'عدّاد السيرفر', en: 'Server counter' } });
    var mVerdict = api.metric({ label: { ar: 'آخر محاولة', en: 'Last attempt' } });

    // HOTP (RFC 4226): HMAC-SHA1 على العدّاد كـ٨ بايت، ثم اقتطاع ديناميكي
    function hotp(ctr) {
      var msg = [], x = ctr, i;
      for (i = 7; i >= 0; i--) { msg[i] = x & 255; x = Math.floor(x / 256); }
      var h = CR.hmac(KEY, msg, CR.sha1);
      var off = h[19] & 0x0f;
      var bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 255) << 16) | ((h[off + 2] & 255) << 8) | (h[off + 3] & 255);
      var s = String(bin % 1000000);
      while (s.length < 6) s = '0' + s;
      return s;
    }
    // متجهات الاختبار المنشورة في RFC 4226 Appendix D
    var VEC = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    var vecOk = VEC.every(function (v, i) { return hotp(i) === v; });

    function send() {
      lastCode = hotp(clientCtr);
      var matched = -1;
      for (var k = 0; k <= window; k++) if (hotp(serverCtr + k) === lastCode) { matched = serverCtr + k; break; }
      if (matched >= 0) { serverCtr = matched + 1; replayBlocked = false; log.push({ code: lastCode, ok: true, ctr: clientCtr, resync: matched - (serverCtr - 1) }); }
      else { replayBlocked = true; log.push({ code: lastCode, ok: false, ctr: clientCtr, resync: 0 }); }
      clientCtr++;
      if (log.length > 5) log.shift();
      draw();
    }
    function drop() { clientCtr++; log.push({ drop: true, ctr: clientCtr - 1 }); if (log.length > 5) log.shift(); draw(); }
    function reset() { clientCtr = 0; serverCtr = 0; log = []; lastCode = null; replayBlocked = false; draw(); }

    api.ui.button(api.panel, { label: { ar: 'العميل يولّد ويسجّل دخول', en: 'Client generates and logs in' }, primary: true, onclick: send });
    api.ui.button(api.panel, { label: { ar: 'ضيّع رمز (تقدم بدون إرسال)', en: 'Drop a code (advance, do not send)' }, onclick: drop });
    api.ui.segmented(api.panel, {
      label: { ar: 'نافذة التحقق', en: 'Verification window' }, value: '1',
      options: [{ value: '0', label: { ar: '٠', en: '0' } }, { value: '1', label: { ar: '١', en: '1' } }, { value: '3', label: { ar: '٣', en: '3' } }],
      onchange: function (v) { window = parseInt(v, 10); draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'أعد الضبط', en: 'Reset' }, onclick: reset });
    CU.note(api.panel, api.t(
      '<b>الفرق عن TOTP:</b> الساعة بتتقدم لوحدها، والعدّاد بيتقدم بالفعل. عشان كده HOTP محتاج مزامنة صريحة، وTOTP محتاج تسامح زمني.',
      '<b>Versus TOTP:</b> a clock moves by itself, a counter only moves on use. HOTP therefore needs explicit resync, while TOTP needs clock tolerance.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, api.t('السرّ: "12345678901234567890" (متجهات RFC 4226) — التحقق من المتجهات: ', 'secret: "12345678901234567890" (RFC 4226 vectors) — vector check: ') + (vecOk ? '✓' : '✗'), x, y, vecOk ? '#5bd97a' : '#ef6472', { size: 10 });
      y += 22;
      CU.label(ctx, api.t('عدّاد العميل', 'client counter') + ': ' + clientCtr + '    ' + api.t('عدّاد السيرفر', 'server counter') + ': ' + serverCtr + '    ' + api.t('نافذة', 'window') + ': ' + window, x, y, '#93a6c0', { size: 11 });
      y += 22;
      // رموز نافذة السيرفر
      CU.label(ctx, api.t('السيرفر بيجرّب:', 'server tries:'), x, y, '#e7eefc', { size: 10 });
      y += 18;
      for (i = 0; i <= window; i++) {
        var code = hotp(serverCtr + i);
        var hit = lastCode && code === lastCode && i === 0 || (lastCode && code === lastCode);
        CU.label(ctx, api.t('عدّاد ', 'counter ') + (serverCtr + i) + ' → ' + code, x + 12 + i * 150, y, hit ? '#5bd97a' : '#8ea0bb', { size: 10 });
      }
      y += 22;
      if (lastCode) CU.label(ctx, api.t('آخر رمز أُرسل: ', 'last code sent: ') + lastCode, x, y, replayBlocked ? '#ef6472' : '#37d6c2', { size: 12 });
      y += 24;
      for (i = 0; i < log.length; i++) {
        var e = log[i];
        var txt = e.drop ? api.t('— رمز ضاع عند العدّاد ' + e.ctr, '— code lost at counter ' + e.ctr)
          : (e.ok ? api.t('✓ مقبول عند العدّاد ' + e.ctr, '✓ accepted at counter ' + e.ctr) : api.t('✗ مرفوض: بره النافذة (العدّاد ' + e.ctr + ')', '✗ rejected: outside the window (counter ' + e.ctr + ')'));
        CU.label(ctx, txt, x + 12, y, e.drop ? '#8ea0bb' : (e.ok ? '#5bd97a' : '#ef6472'), { size: 10 });
        y += 16;
      }
      mClient.set(String(clientCtr));
      mServer.set(String(serverCtr));
      mVerdict.set(log.length ? (log[log.length - 1].drop ? api.t('ضائع', 'lost') : (log[log.length - 1].ok ? api.t('مقبول', 'accepted') : api.t('مرفوض', 'rejected'))) : '—');
    }

    api.setTakeaway(api.t(
      'الرمز بيتحسب من حالة مشتركة لازم تفضل متزامنة. النافذة بتصلّح الانحراف، وكل خطوة في النافذة بتوسّع هامش التخمين — عشان كده النوافذ صغيرة في الواقع.',
      'The code comes from shared state that must stay in step. The window repairs drift, and every extra step in it widens the guessing margin — which is why real windows are small.'));
    draw();
    api.anim(function () { draw(); });
  }
});
