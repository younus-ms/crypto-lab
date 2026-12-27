LAB.define({
  id: 'replay', num: 69, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 10a8 8 0 0114-4"/><path d="M20 14a8 8 0 01-14 4"/><path d="M18 3v4h-4M6 21v-4h4"/></svg>',
  title: { ar: 'إعادة الإرسال: رسالة صحيحة مرتين', en: 'Replay: a valid message, sent twice' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'رسالة موقّعة وصحيحة، لو اتعادت زي ما هي، الخادم ينفّذها مرتين — إلا لو فيه nonce أو وقت.', en: 'A signed, valid message executed twice does double damage, unless a nonce or a timestamp stops it.' },
  fact: {
    ar: 'التوقيع بيثبت مين بعت الرسالة، مش إنها جديدة. مهاجم بيسمع «حوّل ١٠٠» ويبعتها تاني: التوقيع سليم، والتحويل بيتكرر. الحلول: nonce فريد لكل رسالة مع كاش للمستخدم، أو طابع وقت ضيق مع رفض المكرر، أو عدّاد متزايد لكل طرف. TLS 1.3 بيستخدم أرقام تسلسل للسجلات، والبروتوكولات المالية رسالة طلب فريدة مع تخزين مؤقت.',
    en: 'A signature proves who sent a message, not that it is new. An attacker who records a transfer and sends it again has a valid signature and a repeated transfer. The fixes: a unique nonce per message with a cache of used values, a tight timestamp with duplicate rejection, or a monotonic counter per peer. TLS 1.3 uses record sequence numbers, and financial protocols use a unique request id with a store.'
  },
  tryThis: { ar: '<b>جرّب:</b> «أرسل» ثم «أعد الإرسال» — مع الحماية بيترفض، ومن غيرها بيتنفّذ تاني.', en: '<b>Try this:</b> send, then replay. With protection it is refused; without it the transfer happens again.' },
  schematic: false,
  source: { label: 'RFC 8446 §5.3; OWASP ASVS V3 (anti-replay)', url: 'https://www.rfc-editor.org/rfc/rfc8446' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var key = CR.utf8('shared-secret-32-bytes-long-1234');
    var protectedMode = true;
    var used = {}, balance = 1000, lastMsg = null, log = [], seq = 0;

    var mBal = api.metric({ label: { ar: 'الرصيد', en: 'Balance' } });
    var mVer = api.metric({ label: { ar: 'التحقق', en: 'Check' } });
    var mMode = api.metric({ label: { ar: 'الحماية', en: 'Protection' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'حماية من الإعادة', en: 'Replay protection' }, value: true,
      onLabel: { ar: 'nonce + وقت', en: 'nonce + time' }, offLabel: { ar: 'بدون حماية', en: 'none' },
      onchange: function (v) { protectedMode = v; reset(); }
    });
    api.ui.button(api.panel, { label: { ar: 'أرسل ١٠٠', en: 'Send 100' }, primary: true, onclick: function () { send(); } });
    api.ui.button(api.panel, { label: { ar: 'أعد الإرسال', en: 'Replay' }, onclick: function () { replay(); } });

    function reset() { used = {}; balance = 1000; lastMsg = null; log = []; seq = 0; draw(); }

    function build() {
      seq++;
      var body = 'amount=100;to=bob;nonce=' + CR.hex(CR.rand(4)) + ';t=' + (1000 + seq);
      return { body: body, sig: CR.hmac(key, CR.utf8(body)) };
    }
    function verify(msg) {
      var sigOk = CR.ctEqual(CR.hmac(key, CR.utf8(msg.body)), msg.sig);
      if (!sigOk) return { ok: false, why: api.t('توقيع غلط', 'bad signature') };
      if (!protectedMode) return { ok: true, why: api.t('توقيع سليم (وبس)', 'signature only') };
      var nonce = /nonce=([0-9a-f]+)/.exec(msg.body)[1];
      if (used[nonce]) return { ok: false, why: api.t('nonce مستخدم قبل كده', 'nonce already used') };
      used[nonce] = true;
      return { ok: true, why: api.t('nonce جديد وتوقيع سليم', 'fresh nonce, valid signature') };
    }
    function send() {
      lastMsg = build();
      var v = verify(lastMsg);
      if (v.ok) balance -= 100;
      log.push({ ar: 'إرسال: ' + v.why, en: 'send: ' + v.why, ok: v.ok });
      draw();
    }
    function replay() {
      if (!lastMsg) return;
      var v = verify(lastMsg);
      if (v.ok) balance -= 100;
      log.push({ ar: 'إعادة إرسال: ' + v.why, en: 'replay: ' + v.why, ok: v.ok });
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('الرسالة الأخيرة', 'last message'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + (lastMsg ? lastMsg.body : '—') + '\u202C', x + 6, y + 20, '#f7b23f', { size: 9.5, mono: true });
      CU.label(ctx, api.t('التوقيع', 'signature'), x, y + 42, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 70, y + 34, lastMsg ? lastMsg.sig.slice(0, 8) : [], { cw: 22, ch: 14, cols: 8, size: 7.5, color: '#a78bfa' });

      y += 64;
      log.slice(-6).forEach(function (l, i) {
        CU.label(ctx, (l.ok ? '✓ ' : '✗ ') + api.t(l.ar, l.en), x + 6, y + i * 18, l.ok ? '#5bd97a' : '#ef6472', { size: 9.5 });
      });

      y += Math.max(1, log.slice(-6).length) * 18 + 16;
      CU.label(ctx, api.t('الرصيد: ' + balance, 'balance: ' + balance), x, y, balance < 1000 ? '#ef6472' : '#5bd97a', { size: 11 });

      mBal.set(String(balance));
      mBal.tone(balance < 1000 ? '#ef6472' : '#5bd97a');
      mVer.set(protectedMode ? api.t('محمي', 'protected') : api.t('مكشوف', 'exposed'));
      mVer.tone(protectedMode ? '#5bd97a' : '#ef6472');
      mMode.set(protectedMode ? 'nonce' : '—');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التوقيع مش بيقول «جديدة». عشان تمنع الإعادة، لازم حالة على الخادم (nonce مستخدم) أو وقت ضيق أو عدّاد.',
      '<b>Takeaway:</b> a signature does not say “fresh”. Stopping replay needs server state (used nonces), a tight timestamp, or a counter.'));
    api.anim(function () { draw(); });
    send();
  }
});
