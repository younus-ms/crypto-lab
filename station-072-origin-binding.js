LAB.define({
  id: 'origin-binding', num: 72, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16"/></svg>',
  title: { ar: 'التوقيع مربوط بالموقع', en: 'Signatures bound to a site' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'الرمز السري بيتكتب في أي موقع. توقيع WebAuthn فيه اسم الموقع جوّاه، فما يصلحش على موقع تاني.', en: 'A one-time code can be typed into any site. A WebAuthn signature carries the site name inside it, so it does not work anywhere else.' },
  fact: {
    ar: 'في WebAuthn المصادقة توقيع على (نطاق الموقع، التحدي، علامات المصادقة). المتصفح بيحط النطاق بنفسه، والصفحة ما تقدرش تغيّره. المهاجم اللي بيقلّد الموقع بيحصل على توقيع لنطاقه هو، والخادم الحقيقي بيرفضه. مقارنة: رمز TOTP أو كلمة سر — أي حد يقدر ياخدهم ويكتبهم في أي مكان. ده الفرق بين عامل ثانٍ وعامل مقاوم للتصيّد.',
    en: 'In WebAuthn the authentication is a signature over the site domain, the challenge and authenticator flags. The browser supplies the domain and the page cannot change it. An attacker impersonating the site gets a signature for the attacker’s own domain, and the real server rejects it. Compare a TOTP code or a password: whoever obtains them can type them anywhere. That is the difference between a second factor and a phishing-resistant factor.'
  },
  tryThis: { ar: '<b>جرّب:</b> وقّع للموقع الصح، وبعدين غيّر النطاق لموقع مزيّف — التوقيع بيفشل عند الخادم الحقيقي.', en: '<b>Try this:</b> sign for the real site, then change the domain to a fake one: the signature fails at the real server.' },
  schematic: false,
  source: { label: 'W3C WebAuthn Level 2 §6.1 (client data, origin); FIDO2', url: 'https://www.w3.org/TR/webauthn-2/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var K = CR.rsaKeygen(256, 65537n);
    var challenge = 'ch_7f3a91c2';
    var signedFor = 'bank.example', verifyAt = 'bank.example', sigInt = null, sigBytes = null;

    var mVerdict = api.metric({ label: { ar: 'الخادم', en: 'Server' } });
    var mBound = api.metric({ label: { ar: 'النطاق في التوقيع', en: 'Domain in signature' } });

    function payload(origin) { return origin + '|' + challenge; }

    api.ui.segmented(api.panel, {
      label: { ar: 'المتصفح بيوقّع لـ', en: 'Browser signs for' }, value: 'bank.example',
      options: [{ value: 'bank.example', label: { ar: 'bank.example', en: 'bank.example' } }, { value: 'bank-example.evil', label: { ar: 'bank-example.evil', en: 'bank-example.evil' } }],
      onchange: function (v) { signedFor = v; sign(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الخادم بيتحقق عند', en: 'Server verifies at' }, value: 'bank.example',
      options: [{ value: 'bank.example', label: { ar: 'bank.example', en: 'bank.example' } }, { value: 'bank-example.evil', label: { ar: 'bank-example.evil', en: 'bank-example.evil' } }],
      onchange: function (v) { verifyAt = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>النقطة:</b> الخادم الحقيقي بيتحقق على نطاقه هو. توقيع اتعمل لنطاق تاني ما ينفعش — وده اللي بيمنع التصيّد، مش إن المستخدم بياخد باله.',
      '<b>The point:</b> the real server verifies against its own domain. A signature made for another domain does not fit, and that is what stops phishing, not the user noticing.'));

    function sign() {
      sigInt = CR.rsaSign(payload(signedFor), K.d, K.n);
      sigBytes = CR.bigToBytes(sigInt, 64);
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ok = sigInt !== null && CR.rsaVerify(payload(verifyAt), sigInt, K.e, K.n);
      var x = 26, y = 34;

      CU.label(ctx, api.t('التحدي من الخادم', 'challenge from the server'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + challenge + '\u202C', x + 6, y + 20, '#37d6c2', { size: 10, mono: true });

      y += 44;
      CU.label(ctx, api.t('البيانات الموقّعة (clientDataJSON مبسّطة)', 'the signed payload (clientDataJSON, simplified)'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + payload(signedFor) + '\u202C', x + 6, y + 20, '#f7b23f', { size: 10, mono: true });

      y += 44;
      CU.label(ctx, api.t('التوقيع', 'signature'), x, y, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 70, y - 10, sigBytes ? sigBytes.slice(0, 8) : [], { cw: 22, ch: 15, cols: 8, size: 7.5, color: '#a78bfa' });

      y += 34;
      CU.label(ctx, api.t('الخادم بيتحقق على: ' + verifyAt, 'server verifies against: ' + verifyAt), x, y, '#93a6c0', { size: 10 });

      y += 24;
      var col = ok ? '#5bd97a' : '#ef6472';
      CU.box(ctx, x, y, Math.min(430, w - 60), 32, col + '18', col + '55', 7);
      CU.label(ctx, ok ? api.t('✓ دخول مقبول — التوقيع بيخص النطاق ده', '✓ sign-in accepted: the signature belongs to this domain')
        : api.t('✗ مرفوض — التوقيع اتعمل لنطاق تاني', '✗ refused: the signature was made for another domain'), x + 14, y + 21, col, { size: 10 });

      y += 48;
      CU.label(ctx, api.t('الموقع المزيّف ممكن ياخد توقيع، لكن لنطاقه هو — مش لنطاقك.',
        'A fake site can obtain a signature, but for its own domain, not for yours.'), x, y, '#6b7f99', { size: 9.5 });

      mVerdict.set(ok ? api.t('قبل', 'accepted') : api.t('رفض', 'refused'));
      mVerdict.tone(col);
      mBound.set(signedFor);
      mBound.tone('#a78bfa');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مقاومة التصيّد بتيجي من ربط التوقيع بالموقع، مش من انتباه المستخدم. اللي بيتوقّع لنطاق ما ينفعش على غيره.',
      '<b>Takeaway:</b> phishing resistance comes from binding the signature to the site, not from the user being careful. A signature for one domain does not work on another.'));
    api.anim(function () { draw(); });
    sign();
  }
});
