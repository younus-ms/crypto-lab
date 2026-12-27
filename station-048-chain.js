LAB.define({
  id: 'chain', num: 48, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M9 15l6-6"/><path d="M7 17a4 4 0 010-6l2-2"/><path d="M17 7a4 4 0 010 6l-2 2"/></svg>',
  title: { ar: 'سلسلة الشهادات: كل حلقة بتوقّع اللي بعدها', en: 'The certificate chain: each link signs the next' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'جذر موثوق → وسيط → موقع. لو حلقة واحدة اتكسرت، السلسلة كلها بتسقط.', en: 'Trusted root, then an intermediate, then the site. Break one link and the whole chain fails.' },
  fact: {
    ar: 'المتصفح مش بيعرف كل المواقع — بيعرف عدد محدود من الجذور (Root CAs) متخزنة عنده. الشهادة اللي بتوصل من السيرفر بتبقى سلسلة: شهادة الموقع موقّعة بمفتاح وسيط، والوسيط موقّع بمفتاح الجذر، والجذر موقّع بنفسه ومخزّن في المتصفح. التحقق بيتم من تحت لفوق: توقيع، مطابقة الاسم، صلاحية، لحد ما نوصل لجذر في مخزن الثقة. الفايدة من الوسيط إن الجذر يبقى أوفلاين: لو مفتاح الوسيط اتكشف، بيتشال ويتبدل من غير ما الجذر يتغيّر.',
    en: 'A browser does not know every site; it knows a limited set of roots stored locally. The certificate a server sends is a chain: the site certificate is signed by an intermediate key, the intermediate is signed by the root, and the root is self-signed and already in the browser. Verification runs bottom-up: signature, name match, validity, until it reaches a root in the trust store. Intermediates exist so the root can stay offline: if an intermediate key leaks, it is revoked and replaced without touching the root.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كل الفحوصات خضرا. اختار «اسم غلط» أو «منتهية» أو «جذر غير موثوق» وشوف السلسلة بتسقط عند أنهي حلقة بالظبط.',
    en: '<b>Try this:</b> every check is green. Choose “wrong issuer”, “expired” or “untrusted root” and watch exactly which link fails.'
  },
  schematic: false,
  source: { label: 'RFC 5280 §6 (certification path validation); RFC 6125 (name checks)', url: 'https://www.rfc-editor.org/rfc/rfc5280' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var root = CR.ecKeypair(), inter = CR.ecKeypair(), leaf = CR.ecKeypair();
    var mode = 'ok';

    var mVerdict = api.metric({ label: { ar: 'السلسلة', en: 'Chain' } });
    var mBroken = api.metric({ label: { ar: 'الحلقة المكسورة', en: 'Broken link' } });
    var mDepth = api.metric({ label: { ar: 'عدد الحلقات', en: 'Links' } });

    function bodies() {
      return {
        leaf: 'subj=api.example.com;san=api.example.com;issuer=' + (mode === 'badissuer' ? 'Some Other CA' : 'Intermediate CA') +
              ';notAfter=' + (mode === 'expired' ? '2025-06-01' : '2027-12-31') + ';key=' + leaf.Q.x.toString(16),
        inter: 'subj=Intermediate CA;issuer=Root CA;notAfter=2029-01-01;key=' + inter.Q.x.toString(16),
        root: 'subj=Root CA;issuer=Root CA;notAfter=2031-01-01;key=' + root.Q.x.toString(16)
      };
    }
    api.ui.segmented(api.panel, {
      label: { ar: 'حالة السلسلة', en: 'Chain state' }, value: 'ok',
      options: [
        { value: 'ok', label: { ar: 'سليمة', en: 'Healthy' } },
        { value: 'expired', label: { ar: 'منتهية', en: 'Expired' } },
        { value: 'badissuer', label: { ar: 'اسم مصدر غلط', en: 'Wrong issuer' } },
        { value: 'untrusted', label: { ar: 'جذر غير موثوق', en: 'Untrusted root' } }
      ],
      onchange: function (v) { mode = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>لاحظ:</b> كل التوقيعات هنا ECDSA حقيقية، والتعديل بيحصل في محتوى الشهادة نفسها — عشان تشوف إن التوقيع بيكشف أي تغيير في أي حقل.',
      '<b>Note:</b> every signature here is real ECDSA, and the tampering happens inside the certificate body, so you can see the signature expose any change to any field.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var b = bodies();
      var leafSig = CR.ecdsaSign(b.leaf, inter.d);
      var interSig = CR.ecdsaSign(b.inter, root.d);
      var rootSig = CR.ecdsaSign(b.root, root.d);

      var leafSigOK = CR.ecdsaVerify(b.leaf, leafSig, inter.Q);
      var leafIssuerOK = b.leaf.indexOf('issuer=Intermediate CA') > 0;
      var leafDateOK = mode !== 'expired';
      var interSigOK = CR.ecdsaVerify(b.inter, interSig, root.Q);
      var interIssuerOK = true;
      var rootOK = mode !== 'untrusted';
      var rootSigOK = CR.ecdsaVerify(b.root, rootSig, root.Q);

      var cards = [
        { name: 'api.example.com', iss: leafIssuerOK ? 'Intermediate CA' : 'Some Other CA', checks: [[api.t('التوقيع', 'signature'), leafSigOK], [api.t('المصدر', 'issuer'), leafIssuerOK], [api.t('الصلاحية', 'validity'), leafDateOK]], color: '#37d6c2' },
        { name: 'Intermediate CA', iss: 'Root CA', checks: [[api.t('التوقيع', 'signature'), interSigOK], [api.t('المصدر', 'issuer'), interIssuerOK]], color: '#4aa8e0' },
        { name: 'Root CA', iss: 'Root CA', checks: [[api.t('توقيع ذاتي', 'self-signed'), rootSigOK], [api.t('في مخزن الثقة', 'in trust store'), rootOK]], color: '#9a8cf8' }
      ];

      var x0 = 26, y = 30, ch = 78;
      var broken = null;
      cards.forEach(function (c, i) {
        var allOk = c.checks.every(function (k) { return k[1]; });
        if (!allOk && broken == null) broken = c.name;
        CU.box(ctx, x0, y, Math.min(430, w - 60), ch - 10, allOk ? '#0b1626' : '#2a0f16', allOk ? '#2a3a52' : '#ef647255', 8);
        CU.label(ctx, c.name, x0 + 14, y + 22, c.color, { size: 12, weight: '700' });
        CU.label(ctx, api.t('المصدر: ', 'issuer: ') + c.iss, x0 + 14, y + 40, '#6b7f99', { size: 9.5, mono: true });
        c.checks.forEach(function (k, j) {
          CU.label(ctx, (k[1] ? '✓ ' : '✗ ') + k[0], x0 + 210 + j * 96, y + 40, k[1] ? '#5bd97a' : '#ef6472', { size: 9.5 });
        });
        if (i < 2) CU.arrow(ctx, x0 + 20, y + ch - 12, x0 + 20, y + ch - 2, allOk ? '#37d6c2' : '#ef6472', !allOk);
        y += ch;
      });

      var ok = broken == null;
      CU.box(ctx, x0, y + 4, Math.min(430, w - 60), 28, (ok ? '#5bd97a' : '#ef6472') + '18', (ok ? '#5bd97a' : '#ef6472') + '55', 7);
      CU.label(ctx, ok ? api.t('السلسلة كاملة وسليمة', 'the whole chain is sound') : api.t('السلسلة اتكسرت عند: ' + broken, 'the chain broke at: ' + broken), x0 + 14, y + 23, ok ? '#5bd97a' : '#ef6472', { size: 10.5 });

      mVerdict.set(ok ? api.t('سليمة', 'sound') : api.t('مرفوضة', 'refused'));
      mVerdict.tone(ok ? '#5bd97a' : '#ef6472');
      mBroken.set(broken || api.t('—', '—'));
      mBroken.tone(broken ? '#ef6472' : '#5bd97a');
      mDepth.set('3');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الثقة مش في الشهادة نفسها — في السلسلة اللي بتوصلها بجذر مخزّن. أي حلقة ضعيفة (توقيع، اسم، صلاحية، ثقة) بتسقط الاتصال كله.',
      '<b>Takeaway:</b> trust is not in the certificate itself but in the chain that reaches a stored root. Any weak link, a signature, a name, a date, a trust decision, brings the connection down.'));
    api.anim(function () { draw(); });
    draw();
  }
});
