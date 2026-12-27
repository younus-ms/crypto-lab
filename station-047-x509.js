LAB.define({
  id: 'x509', num: 47, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 9h8M8 13h5"/></svg>',
  title: { ar: 'الشهادة: هوية موقّعة، مش مجرد اسم', en: 'A certificate: a signed identity, not just a name' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'الشهادة = اسم + مفتاح عام + صلاحية + توقيع من جهة موثوقة. التوقيع هو اللي يخلي الاسم ذا معنى.', en: 'A certificate is a name, a public key, a validity window and a signature by a trusted party. The signature is what gives the name meaning.' },
  fact: {
    ar: 'شهادة X.509 بتحزم: الاسم (Subject)، النطاقات المسموحة (SAN)، المفتاح العام، فترة الصلاحية، ومين أصدرها (Issuer) — كل ده موقّع بمفتاح الجهة المصدرة. المتصفح بيعمل تلات حاجات: (١) يتأكد إن التوقيع سليم بمفتاح الجهة المصدرة، (٢) إن الاسم اللي بيدور عليه موجود فعلًا في SAN (مع قاعدة * للنطاقات الفرعية، بمستوى واحد بس)، (٣) إن التاريخ الحالي داخل فترة الصلاحية. أي واحدة تفشل، الاتصال بيقف. الشهادة مش سرّ — المفتاح العام فيها علني، والقيمة كلها في التوقيع.',
    en: 'An X.509 certificate packs the subject name, the permitted hostnames (SAN), the public key, the validity window and the issuer, all signed with the issuer’s key. A browser does three things: check that the signature verifies under the issuer’s key, check that the hostname it wants appears in the SAN (with a wildcard rule covering exactly one label), and check that today falls inside the validity window. If any check fails, the connection stops. A certificate is not a secret: its public key is public and its whole value is in the signature.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر النطاق المطلوب: api.example.com بيطابق، example.org لأ. غيّر تاريخ الصلاحية لسنة فاتت وشوف الشهادة بتبقى مرفوضة رغم إن توقيعها سليم.',
    en: '<b>Try this:</b> change the requested hostname: api.example.com matches, example.org does not. Move the validity into the past and the certificate is refused even though its signature still verifies.'
  },
  schematic: false,
  source: { label: 'RFC 5280 §4.2 (SAN, validity); CA/Browser Forum Baseline Requirements §3.2.2.6 (wildcards)', url: 'https://www.rfc-editor.org/rfc/rfc5280' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var ca = CR.ecKeypair(), leaf = CR.ecKeypair();
    var host = 'api.example.com';
    var expired = false;

    var mSig = api.metric({ label: { ar: 'التوقيع', en: 'Signature' } });
    var mName = api.metric({ label: { ar: 'الاسم', en: 'Hostname' } });
    var mVerdict = api.metric({ label: { ar: 'المتصفح', en: 'Browser' } });

    function certBody() {
      return 'subject=api.example.com;san=*.example.com,example.com;issuer=Instinct Test CA;notAfter=' + (expired ? '2026-06-01' : '2027-12-31') + ';key=' + leaf.Q.x.toString(16);
    }
    var sig = CR.ecdsaSign(certBody(), ca.d);

    // قاعدة النطاق: * بتغطي مستوى واحد بس
    function nameMatches(pattern, want) {
      if (pattern === want) return true;
      if (pattern.indexOf('*.') === 0) {
        var rest = pattern.slice(2);
        var i = want.indexOf('.');
        return i > 0 && want.slice(i + 1) === rest;
      }
      return false;
    }
    api.ui.text(api.panel, { label: { ar: 'النطاق اللي المتصفح بيدور عليه', en: 'The hostname the browser wants' }, value: host, maxLength: 40, oninput: function (v) { host = v; draw(); } });
    api.ui.toggle(api.panel, {
      label: { ar: 'الصلاحية', en: 'Validity' }, value: false,
      onLabel: { ar: 'منتهية', en: 'Expired' }, offLabel: { ar: 'سارية', en: 'Valid' },
      onchange: function (v) { expired = v; sig = CR.ecdsaSign(certBody(), ca.d); draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>ملاحظة:</b> التوقيع هنا ECDSA حقيقي على نص الشهادة، والمفتاح العام نقطة P-256 فعلية. الشهادة الحقيقية بترمّز نفس الحقول بـDER، والفكرة واحدة.',
      '<b>Note:</b> the signature here is real ECDSA over the certificate text, and the public key is a real P-256 point. A real certificate DER-encodes the same fields; the idea is identical.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var sigOK = CR.ecdsaVerify(certBody(), sig, ca.Q);
      var nameOK = ['*.example.com', 'example.com'].some(function (p) { return nameMatches(p, host); });
      var dateOK = !expired;
      var all = sigOK && nameOK && dateOK;

      var x0 = 26, y = 34;
      function row(label, value, ok, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10 });
        CU.label(ctx, '\u202A' + value + '\u202C', x0 + 150, y, color || '#eaf1fa', { size: 10.5, mono: true });
        if (ok != null) CU.label(ctx, ok ? '✓' : '✗', x0 + 120, y, ok ? '#5bd97a' : '#ef6472', { size: 11 });
        y += 24;
      }
      row('Subject', 'api.example.com');
      row('SAN', '*.example.com, example.com', nameOK, nameOK ? '#5bd97a' : '#ef6472');
      row('Issuer', 'Instinct Test CA');
      row(api.t('الصلاحية', 'Validity'), expired ? '2026-01-01 → 2026-06-01' : '2026-01-01 → 2027-12-31', dateOK, dateOK ? '#5bd97a' : '#ef6472');
      row(api.t('المفتاح العام', 'Public key'), leaf.Q.x.toString(16).slice(0, 22) + '…', null, '#37d6c2');
      row(api.t('التوقيع (ECDSA)', 'Signature (ECDSA)'), sig.r.toString(16).slice(0, 22) + '…', sigOK, sigOK ? '#5bd97a' : '#ef6472');

      CU.label(ctx, api.t('النطاق المطلوب: ' + host, 'requested host: ' + host), x0, y + 8, '#f7b23f', { size: 10.5 });
      CU.label(ctx, nameOK ? api.t('مطابق لـ SAN', 'matches the SAN') : api.t('مش موجود في SAN — المتصفح بيمنع', 'not in the SAN: the browser refuses'), x0, y + 28, nameOK ? '#5bd97a' : '#ef6472', { size: 10.5 });

      CU.box(ctx, x0, y + 44, Math.min(430, w - 60), 30, (all ? '#5bd97a' : '#ef6472') + '18', (all ? '#5bd97a' : '#ef6472') + '55', 7);
      CU.label(ctx, all ? api.t('قفل أخضر: كل الفحوصات نجحت', 'green lock: every check passed') : api.t('تحذير: الشهادة مرفوضة', 'warning: the certificate is refused'), x0 + 14, y + 64, all ? '#5bd97a' : '#ef6472', { size: 11 });

      mSig.set(sigOK ? api.t('سليم', 'valid') : api.t('مكسور', 'broken'));
      mSig.tone(sigOK ? '#5bd97a' : '#ef6472');
      mName.set(nameOK ? api.t('مطابق', 'matches') : api.t('مختلف', 'mismatch'));
      mName.tone(nameOK ? '#5bd97a' : '#ef6472');
      mVerdict.set(all ? api.t('يقبل', 'accepts') : api.t('يرفض', 'refuses'));
      mVerdict.tone(all ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الشهادة بتجاوب على سؤال واحد: «مين صاحب المفتاح العام ده؟». التوقيع بيربط المفتاح بالاسم، والصلاحية بتحط حد زمني للربط ده.',
      '<b>Takeaway:</b> a certificate answers one question: who owns this public key? The signature binds the key to the name, and the validity window puts a time limit on that binding.'));
    api.anim(function () { draw(); });
    draw();
  }
});
