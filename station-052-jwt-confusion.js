LAB.define({
  id: 'jwt-confusion', num: 52, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h7M13 8h7M4 16h7M13 16h7"/><path d="M11 5v14" stroke-dasharray="2 2"/></svg>',
  title: { ar: 'خلط الخوارزميات: مفتاح عام بيتحوّل لسرّ', en: 'Algorithm confusion: a public key becomes a secret' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'لو السيرفر بياخد الخوارزمية من الرأس، المهاجم يقول HS256 ويوقّع بالمفتاح العام — اللي هو علني.', en: 'If the server takes the algorithm from the header, the attacker says HS256 and signs with the public key, which is public.' },
  fact: {
    ar: 'في RS256 التوقيع بيتعمل بالمفتاح الخاص ويتحقق بالمفتاح العام. في HS256 التوقيع والتحقق بنفس السرّ. لو المكتبة بتقرأ alg من الرأس، المهاجم يبعت توكن بـalg: HS256 ويحسب الـHMAC مستخدمًا المفتاح العام (المتاح للجميع) كأنه سرّ. المكتبة بتحسب HMAC بنفس البايتات، فالتوكن بيتقبل — والمهاجم بقى أي مستخدم يختاره. الحل: الخوارزمية ثابتة في الكود، والمفتاح المستخدم للتحقق ما يتغيّرش نوعه حسب مدخل خارجي (RFC 8725 §3.1).',
    en: 'With RS256 the signature is made with the private key and checked with the public key. With HS256 signing and verification share one secret. If a library reads alg from the header, an attacker sends a token with alg: HS256 and computes the HMAC using the public key, which everyone has, as if it were a secret. The library hashes the same bytes, so the token is accepted and the attacker becomes any user they like. The fix: fix the algorithm in code, and never let an outside input decide which kind of key the verifier uses (RFC 8725 §3.1).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «السيرفر يثق بالرأس» و«مثبّت RS256». نفس التوكن: الأول بيقبل، والتاني بيرفض.',
    en: '<b>Try this:</b> switch between “the server trusts the header” and “pinned to RS256”. Same token: the first accepts it, the second refuses.'
  },
  schematic: false,
  source: { label: 'RFC 8725 §3.1 (algorithm confusion); CVE-2016-10555 as a public case', url: 'https://www.rfc-editor.org/rfc/rfc8725' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var K = CR.rsaKeygen(256, 65537n);
    var pubBytes = CR.bigToBytes(K.n, Math.ceil(K.n.toString(2).length / 8));
    var pinned = true;

    var mV = api.metric({ label: { ar: 'المتحقق', en: 'Verifier' } });
    var mAlg = api.metric({ label: { ar: 'الخوارزمية المطلوبة', en: 'Requested alg' } });
    var mWho = api.metric({ label: { ar: 'الهوية', en: 'Identity' } });

    function b64(o) { return CR.b64url(CR.utf8(typeof o === 'string' ? o : JSON.stringify(o))); }
    function rs256(payload) {
      var input = b64({ alg: 'RS256', typ: 'JWT' }) + '.' + b64(payload);
      var sig = CR.rsaSign(input, K.d, K.n);
      return { token: input + '.' + CR.b64url(CR.bigToBytes(sig, pubBytes.length)), input: input };
    }
    // التوكن المزوّر: الرأس بيقول HS256، والتوقيع HMAC بالمفتاح العام
    function confused(payload) {
      var input = b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64(payload);
      return input + '.' + CR.b64url(CR.hmac(pubBytes, CR.utf8(input)));
    }
    function verify(token, pin) {
      var parts = token.split('.');
      var head = JSON.parse(CR.fromUtf8(CR.unb64url(parts[0])));
      var input = parts[0] + '.' + parts[1];
      if (pin) {
        if (head.alg !== 'RS256') return { ok: false, why: api.t('خوارزمية غير مسموحة', 'algorithm not allowed') };
        return { ok: CR.rsaVerify(input, CR.bytesToBig(CR.unb64url(parts[2])), K.e, K.n), why: api.t('RS256 فقط', 'RS256 only') };
      }
      if (head.alg === 'HS256') {
        var want = CR.b64url(CR.hmac(pubBytes, CR.utf8(input)));
        return { ok: want === parts[2], why: api.t('HMAC بالمفتاح العام', 'HMAC with the public key') };
      }
      return { ok: CR.rsaVerify(input, CR.bytesToBig(CR.unb64url(parts[2])), K.e, K.n), why: 'RS256' };
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'السيرفر', en: 'Server' }, value: true,
      onLabel: { ar: 'مثبّت RS256', en: 'pinned to RS256' }, offLabel: { ar: 'يثق بالرأس', en: 'trusts the header' },
      onchange: function (v) { pinned = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>السبب الحقيقي:</b> المفتاح العام والمفتاح المتماثل بيتخزّنوا في نفس المتغيّر في كود كتير. أول ما الـalg ييجي من بره، البايتات العلنية بتتحوّل لسرّ من غير ما حد ياخد باله.',
      '<b>The real cause:</b> in a lot of code the public key and the symmetric secret sit in the same variable. The moment alg comes from outside, public bytes quietly become a secret.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var legit = rs256({ sub: 'alice', role: 'user' });
      var forged = confused({ sub: 'mallory', role: 'admin' });
      var vL = verify(legit.token, pinned), vF = verify(forged, pinned);

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('توكن شرعي (RS256)', 'a legitimate token (RS256)'), x0, y, '#93a6c0', { size: 10 });
      y += 16;
      CU.label(ctx, '\u202A' + legit.token.slice(0, 40) + '…\u202C', x0, y, '#37d6c2', { size: 9.5, mono: true });
      y += 18;
      CU.label(ctx, (vL.ok ? '✓ ' : '✗ ') + vL.why, x0 + 10, y, vL.ok ? '#5bd97a' : '#ef6472', { size: 10 });

      y += 28;
      CU.label(ctx, api.t('توكن بـalg: HS256 موقّع بالمفتاح العام', 'a token with alg: HS256 signed with the public key'), x0, y, '#93a6c0', { size: 10 });
      y += 16;
      CU.label(ctx, '\u202A' + forged.slice(0, 40) + '…\u202C', x0, y, '#f7b23f', { size: 9.5, mono: true });
      y += 18;
      CU.label(ctx, (vF.ok ? '✓ ' : '✗ ') + vF.why, x0 + 10, y, vF.ok ? '#ef6472' : '#5bd97a', { size: 10 });

      y += 30;
      var danger = vF.ok;
      CU.box(ctx, x0, y, Math.min(440, w - 60), 30, (danger ? '#ef6472' : '#5bd97a') + '18', (danger ? '#ef6472' : '#5bd97a') + '55', 7);
      CU.label(ctx, danger
        ? api.t('اتقبل توكن بهوية mallory/admin — من مفتاح علني', 'a token claiming mallory/admin was accepted, from a public key')
        : api.t('مرفوض: الخوارزمية مثبّتة، والمفتاح العلني مش سرّ', 'refused: the algorithm is pinned and a public key is no secret'),
        x0 + 14, y + 20, danger ? '#ef6472' : '#5bd97a', { size: 10.5 });

      y += 46;
      CU.label(ctx, api.t('المفتاح العام (بايتات، متاح للكل):', 'the public key (bytes, available to anyone):'), x0, y, '#93a6c0', { size: 10 });
      y += 18;
      CU.hexGrid(ctx, x0, y, pubBytes.slice(0, 24), { cw: 22, ch: 16, cols: 12, size: 8, color: '#6b7f99' });

      mV.set(vF.ok ? api.t('مخترق', 'broken') : api.t('سليم', 'sound'));
      mV.tone(vF.ok ? '#ef6472' : '#5bd97a');
      mAlg.set(pinned ? 'RS256' : api.t('من الرأس', 'from header'));
      mAlg.tone(pinned ? '#5bd97a' : '#ef6472');
      mWho.set(vF.ok ? 'mallory' : 'alice');
      mWho.tone(vF.ok ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الخوارزمية قرار السيرفر مش طلب العميل. أي مكتبة بتخلّي المُدخل يختار نوع التحقق بتفتح باب خلط المفاتيح.',
      '<b>Takeaway:</b> the algorithm is the server’s decision, not the client’s request. Any library that lets input choose the verification type opens the door to key confusion.'));
    api.anim(function () { draw(); });
    draw();
  }
});
