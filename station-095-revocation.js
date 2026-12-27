LAB.define({
  id: 'revocation', num: 95, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M7 17L17 7"/></svg>',
  title: { ar: 'الإبطال: قائمة ولا استعلام؟', en: 'Revocation: a list or a query?' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'الشهادة ممكن تتلغي قبل انتهائها. CRL قائمة موقّعة بتنزل كل فترة، وOCSP استعلام لحظي موقّع. الاتنين بيفشلوا بطرق مختلفة.', en: 'A certificate can be cancelled before it expires. A CRL is a signed list refreshed periodically, OCSP a signed live query. They fail in different ways.' },
  fact: {
    ar: 'الإبطال هو الجزء اللي بيتنسى: الشهادة مسروقة، والمفتاح اتسرب، والصلاحية لسه سنة. CRL (RFC 5280) قائمة موقّعة بكل الأرقام الملغاة، بتنزل كل ساعات أو أيام — فبين النزولين فيه نافذة عمياء، والقوائم بتكبر. OCSP (RFC 6960) استعلام عن شهادة واحدة برد موقّع فيه thisUpdate وnextUpdate — أسرع وأصغر، لكنه يكشف للمهاجم مين بيتكلم مع مين (خصوصية)، ولو السيرفر وقع التطبيق بيختار: fail-open (خطر) أو fail-closed (تعطّل). stapling بيحل جزء: الخادم بيجيب الرد بنفسه ويلزقه في المصافحة. المحطة دي بتوقّع CRL ورد OCSP بمفاتيح RSA حقيقية وتفحص سياسة العميل.',
    en: 'Revocation is the part people forget: the certificate is stolen, the key leaked, and validity still runs for a year. A CRL (RFC 5280) is a signed list of all revoked serials, refreshed every few hours or days — leaving a blind window between issues and growing without bound. OCSP (RFC 6960) asks about one certificate and gets a signed reply with thisUpdate and nextUpdate — smaller and fresher, but it reveals to an eavesdropper who is talking to whom (privacy), and when the responder is down the client must choose: fail-open (risky) or fail-closed (outage). Stapling helps: the server fetches the reply itself and attaches it to the handshake. This station signs a CRL and an OCSP reply with real RSA keys and walks the client policy.'
  },
  tryThis: { ar: '<b>جرّب:</b> ألغِ الشهادة وشوف الطرفين بيرفضوا. بعدين خلّي رد OCSP قديم: السياسة بتنزل للـCRL. بعدين خلّي الاتنين قديمين وشوف الفرق بين fail-open وfail-closed.', en: '<b>Try this:</b> revoke the certificate and both paths refuse. Then make the OCSP reply stale and the policy falls back to the CRL. Then make both stale and watch fail-open against fail-closed.' },
  schematic: false,
  source: { label: 'RFC 5280 §5 (CRL); RFC 6960 (OCSP); RFC 6066 §8 (stapling)', url: 'https://www.rfc-editor.org/rfc/rfc6960' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var ca = CR.rsaKeygen(256);
    var SERIAL = '1A2B';
    var revoked = false, ocspStale = false, crlStale = false, softFail = false;
    var NOW = Date.UTC(2026, 11, 26);

    var mV = api.metric({ label: { ar: 'قرار العميل', en: 'Client' } });
    var mPath = api.metric({ label: { ar: 'المصدر', en: 'Source' } });

    function crl() {
      var body = JSON.stringify({ issuer: 'Instinct CA', thisUpdate: crlStale ? '2026-10-01' : '2026-12-25', revoked: revoked ? [SERIAL] : [] });
      return { body: body, sig: CR.rsaSign(body, ca.d, ca.n), thisUpdate: crlStale ? '2026-10-01' : '2026-12-25' };
    }
    function ocsp() {
      var body = JSON.stringify({ serial: SERIAL, status: revoked ? 'revoked' : 'good', thisUpdate: ocspStale ? '2026-09-01' : '2026-12-26' });
      return { body: body, sig: CR.rsaSign(body, ca.d, ca.n), stale: ocspStale };
    }
    function decide() {
      var o = ocsp(), c = crl();
      var oOk = CR.rsaVerify(o.body, o.sig, ca.e, ca.n) && !o.stale;
      if (oOk) {
        var st1 = JSON.parse(o.body).status;
        return { ok: st1 === 'good', src: 'OCSP', why: st1 === 'good' ? api.t('OCSP: سارية', 'OCSP: good') : api.t('OCSP: ملغاة', 'OCSP: revoked') };
      }
      var cOk = CR.rsaVerify(c.body, c.sig, ca.e, ca.n) && !crlStale;
      if (cOk) {
        var rev = JSON.parse(c.body).revoked.indexOf(SERIAL) >= 0;
        return { ok: !rev, src: 'CRL', why: rev ? api.t('CRL: الرقم في القائمة', 'CRL: the serial is listed') : api.t('CRL: مش في القائمة', 'CRL: not listed') };
      }
      return { ok: softFail, src: api.t('مفيش', 'none'), why: softFail ? api.t('مفيش رد صالح — fail-open (خطر)', 'no valid reply — fail-open (risky)') : api.t('مفيش رد صالح — fail-closed (رفض)', 'no valid reply — fail-closed (refuse)') };
    }

    api.ui.toggle(api.panel, { label: { ar: 'الشهادة ملغاة', en: 'Certificate revoked' }, value: false, onLabel: { ar: 'ملغاة', en: 'revoked' }, offLabel: { ar: 'سارية', en: 'good' }, onchange: function (v) { revoked = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'رد OCSP قديم', en: 'OCSP reply stale' }, value: false, onLabel: { ar: 'قديم', en: 'stale' }, offLabel: { ar: 'حديث', en: 'fresh' }, onchange: function (v) { ocspStale = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'CRL قديمة', en: 'CRL stale' }, value: false, onLabel: { ar: 'قديمة', en: 'stale' }, offLabel: { ar: 'حديثة', en: 'fresh' }, onchange: function (v) { crlStale = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'سياسة fail-open', en: 'fail-open policy' }, value: false, onLabel: { ar: 'مفتوح', en: 'open' }, offLabel: { ar: 'مغلق', en: 'closed' }, onchange: function (v) { softFail = v; draw(); } });
    CU.note(api.panel, api.t(
      '<b>المقايضة:</b> CRL أوثق في التوزيع وأبطأ في التحديث؛ OCSP أسرع وأحدث بس بيحتاج اتصال ويكشف المستخدم. stapling بيجمع: تحديث من الخادم بدون كشف العميل.',
      '<b>The trade:</b> a CRL is easier to distribute and slower to refresh; OCSP is fresher but needs a connection and leaks the user. Stapling combines both: the server refreshes without exposing the client.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var d = decide(), o = ocsp(), c = crl();
      CU.label(ctx, api.t('شهادة برقم ', 'certificate serial ') + SERIAL + api.t(' من Instinct CA', ' from Instinct CA'), x, y, '#93a6c0', { size: 10 }); y += 20;
      CU.label(ctx, api.t('CRL: thisUpdate=', 'CRL: thisUpdate=') + c.thisUpdate + api.t(' · موقّعة ', ' · signed ') + (CR.rsaVerify(c.body, c.sig, ca.e, ca.n) ? '✓' : '✗') + api.t(' · ملغى: ', ' · revoked: ') + (revoked ? SERIAL : api.t('مفيش', 'none')), x, y, crlStale ? '#ef6472' : '#37d6c2', { size: 9 }); y += 18;
      CU.label(ctx, 'OCSP: thisUpdate=' + JSON.parse(o.body).thisUpdate + api.t(' · الحالة ', ' · status ') + JSON.parse(o.body).status + api.t(' · موقّع ', ' · signed ') + (CR.rsaVerify(o.body, o.sig, ca.e, ca.n) ? '✓' : '✗'), x, y, ocspStale ? '#ef6472' : '#37d6c2', { size: 9 }); y += 22;
      CU.label(ctx, api.t('العميل استخدم: ', 'client used: ') + d.src + '   —   ' + d.why, x, y, '#8ea0bb', { size: 10 }); y += 22;
      CU.label(ctx, d.ok ? api.t('✓ الاتصال مكمل', '✓ the connection proceeds') : api.t('✗ الاتصال مرفوض', '✗ the connection is refused'), x, y, d.ok ? '#5bd97a' : '#ef6472', { size: 12 });
      mV.set(d.ok ? api.t('يكمل', 'proceed') : api.t('يرفض', 'refuse'));
      mPath.set(d.src);
    }

    api.setTakeaway(api.t(
      'الإبطال شرط أمني، مش رفاهية: الشهادة السارية ممكن تكون مسروقة. وأي سياسة إبطال لازم تقرر بوضوح: لو مفيش رد، نكمل ولا نرفض؟',
      'Revocation is a security requirement, not a nicety: a valid certificate may be stolen. Every revocation policy must decide clearly: with no reply, do we proceed or refuse?'));
    draw();
    api.anim(function () { draw(); });
  }
});
