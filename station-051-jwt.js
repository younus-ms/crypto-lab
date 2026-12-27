LAB.define({
  id: 'jwt', num: 51, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="7" width="7" height="10" rx="1.5"/><rect x="14" y="7" width="7" height="10" rx="1.5"/></svg>',
  title: { ar: 'JWT: تلات أجزاء، وقرار واحد خطير', en: 'JWT: three parts and one dangerous decision' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'الرأس والحمولة مقروءين لأي حد — التوقيع هو الحماية. والخوارزمية لازم تكون مثبّتة في السيرفر مش قادمة من الرأس.', en: 'Header and payload are readable by anyone; the signature is the protection. And the algorithm must be pinned by the server, never taken from the header.' },
  fact: {
    ar: 'JWT = base64url(الرأس) + "." + base64url(الحمولة) + "." + التوقيع. مش مشفّر: أي حد بيقرأ المحتوى (المستخدم، الصلاحيات، وقت الانتهاء). التوقيع بيحمي من التعديل، بشرط إن السيرفر يعرف بأنهي خوارزمية يتحقق. لو السيرفر بيقرأ alg من الرأس، المهاجم يكتب alg: none ويشيل التوقيع، أو يستخدم خوارزمية تانية — والتحقق بيفشل أو، الأسوأ، بينجح. القاعدة: ثبّت الخوارزمية في الكود، ارفض none، وتحقق من iss وaud وexp بنفسك.',
    en: 'A JWT is base64url(header) + “.” + base64url(payload) + “.” + signature. It is not encrypted: anyone reads the contents (user, roles, expiry). The signature protects against edits, provided the server knows which algorithm to check. If the server reads alg from the header, an attacker writes alg: none and drops the signature, or switches to another algorithm, and verification either fails or, worse, succeeds. The rule: pin the algorithm in code, reject none, and check iss, aud and exp yourself.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شوف التوكن مفكوك. حوّل الـheader لـnone وشوف المتحقق اللي بيثق بالرأس بيقبل، واللي مثبّت الخوارزمية بيرفض.',
    en: '<b>Try this:</b> read the decoded token. Switch the header to none and watch the header-trusting verifier accept while the pinned one refuses.'
  },
  schematic: false,
  source: { label: 'RFC 7519 (JWT); RFC 8725 §3.1 (algorithm pinning)', url: 'https://www.rfc-editor.org/rfc/rfc8725' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var secret = 'demo-hmac-secret-2026';
    var admin = false, pinned = true;

    var mV = api.metric({ label: { ar: 'المتحقق', en: 'Verifier' } });
    var mRole = api.metric({ label: { ar: 'الصلاحية', en: 'Role' } });
    var mAlg = api.metric({ label: { ar: 'الخوارزمية', en: 'Algorithm' } });

    function b64(o) { return CR.b64url(CR.utf8(JSON.stringify(o))); }
    function tokenFor(alg, payload, key) {
      var h = b64({ alg: alg, typ: 'JWT' }), p = b64(payload);
      if (alg === 'none') return h + '.' + p + '.';
      return h + '.' + p + '.' + CR.b64url(CR.hmac(CR.utf8(key), CR.utf8(h + '.' + p)));
    }
    // متحقق بيثق بالرأس: يقرأ alg منه
    function verify(token, key, pin) {
      var parts = token.split('.');
      var head = JSON.parse(CR.fromUtf8(CR.unb64url(parts[0])));
      if (pin && head.alg !== 'HS256') return { ok: false, why: api.t('خوارزمية غير مسموحة', 'algorithm not allowed') };
      if (head.alg === 'none') return { ok: true, why: api.t('لا توقيع — قُبل!', 'no signature: accepted!') };
      var want = CR.b64url(CR.hmac(CR.utf8(key), CR.utf8(parts[0] + '.' + parts[1])));
      return { ok: want === parts[2], why: want === parts[2] ? api.t('توقيع سليم', 'signature valid') : api.t('توقيع مرفوض', 'signature rejected') };
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'المستخدم admin', en: 'User is admin' }, value: false,
      onLabel: { ar: 'admin', en: 'admin' }, offLabel: { ar: 'user', en: 'user' },
      onchange: function (v) { admin = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'السيرفر', en: 'Server' }, value: true,
      onLabel: { ar: 'مثبّت الخوارزمية', en: 'pins the algorithm' }, offLabel: { ar: 'يثق بالرأس', en: 'trusts the header' },
      onchange: function (v) { pinned = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الفرق الجوهري:</b> JWT بيحمي السلامة (محدش يعدّل)، مش السرّية (أي حد يقرا). فما تحطّش فيه بيانات حسّاسة، وثبّت الخوارزمية في الكود.',
      '<b>The key difference:</b> a JWT protects integrity (nobody can edit), not confidentiality (anyone can read). So put no secrets in it, and pin the algorithm in code.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var payload = { sub: 'alice', role: admin ? 'admin' : 'user', exp: 1790000000 };
      var good = tokenFor('HS256', payload, secret);
      var none = tokenFor('none', payload, secret);
      var vGood = verify(good, secret, pinned);
      var vNone = verify(none, secret, pinned);

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('التوكن (ثلاثة أجزاء مفصولة بنقطة)', 'the token (three parts, dot-separated)'), x0, y, '#93a6c0', { size: 10 });
      y += 16;
      CU.label(ctx, '\u202A' + good.slice(0, 44) + '…\u202C', x0, y, '#37d6c2', { size: 10, mono: true });
      y += 18;
      CU.label(ctx, '\u202A' + good.slice(44, 88) + '…\u202C', x0, y, '#f7b23f', { size: 10, mono: true });
      y += 26;

      CU.label(ctx, api.t('الرأس', 'header'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + JSON.stringify({ alg: 'HS256', typ: 'JWT' }) + '\u202C', x0 + 70, y, '#eaf1fa', { size: 10, mono: true });
      y += 20;
      CU.label(ctx, api.t('الحمولة', 'payload'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + JSON.stringify(payload) + '\u202C', x0 + 70, y, '#eaf1fa', { size: 10, mono: true });

      y += 30;
      CU.label(ctx, api.t('توقيع سليم', 'a valid signature'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, (vGood.ok ? '✓ ' : '✗ ') + vGood.why, x0 + 140, y, vGood.ok ? '#5bd97a' : '#ef6472', { size: 10 });
      y += 20;
      CU.label(ctx, api.t('نفس التوكن بـalg: none', 'the same token with alg: none'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, (vNone.ok ? '✓ ' : '✗ ') + vNone.why, x0 + 140, y, vNone.ok ? '#ef6472' : '#5bd97a', { size: 10 });

      y += 30;
      var danger = vNone.ok;
      CU.box(ctx, x0, y, Math.min(430, w - 60), 28, (danger ? '#ef6472' : '#5bd97a') + '18', (danger ? '#ef6472' : '#5bd97a') + '55', 7);
      CU.label(ctx, danger ? api.t('السيرفر قبَل توكن بدون توقيع — تصعيد صلاحيات', 'the server accepted an unsigned token: privilege escalation') : api.t('السيرفر رفض — الخوارزمية مثبّتة', 'the server refused: the algorithm is pinned'), x0 + 14, y + 19, danger ? '#ef6472' : '#5bd97a', { size: 10.5 });

      mV.set(vGood.ok && !vNone.ok ? api.t('سليم', 'sound') : (vNone.ok ? api.t('مخترق', 'broken') : api.t('صالح', 'ok')));
      mV.tone(vNone.ok ? '#ef6472' : '#5bd97a');
      mRole.set(admin ? 'admin' : 'user');
      mRole.tone(admin ? '#f7b23f' : '#93a6c0');
      mAlg.set(pinned ? api.t('مثبّتة', 'pinned') : api.t('من الرأس', 'from header'));
      mAlg.tone(pinned ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> JWT مش صندوق سرّي، هو ختم على بيانات مقروءة. ثبّت الخوارزمية، ارفض none، وتحقق من exp وaud وiss بنفسك.',
      '<b>Takeaway:</b> a JWT is not a secret box, it is a seal on readable data. Pin the algorithm, reject none, and check exp, aud and iss yourself.'));
    api.anim(function () { draw(); });
    draw();
  }
});
