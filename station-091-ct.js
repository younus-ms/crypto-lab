LAB.define({
  id: 'ctlog', num: 91, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 8h10M7 12h10M7 16h6"/></svg>',
  title: { ar: 'سجلات الشفافية: شهادة مخفية بتبان', en: 'Transparency logs: a hidden certificate shows up' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'أي شهادة لازم تتحط في سجل عام قبل ما المتصفح يقبلها. الشهادة اللي بتتصدر في الخفاء بتفضل مسجّلة للجميع.', en: 'Every certificate must land in a public log before a browser accepts it. One issued in the dark stays visible to everyone.' },
  fact: {
    ar: 'شهادة الشفافية (Certificate Transparency، RFC 6962) بتحل مشكلة الثقة العمياء في الـCA: لو سلطة شهادة أصدرت شهادة مزوّرة لنطاقك، مش هتعرف. الحل: كل شهادة لازم تتسجل في سجلات عامة، والسجل بيرجّع SCT (توقيع على هاش الشهادة والوقت ومعرّف السجل)، والمتصفح بيرفض أي شهادة من غير SCT صالح من سجل موثوق. النتيجة إن أي إصدار بقى مرئي وقابل للرصد، وأي شهادة مخالفة بتتكشف. المتصفحات بتقبل SCT من سجل موثوق خلال مدة محددة، أو مع إثبات إدراج في شجرة ميركل (محطة 73). المحطة دي بتوقّع SCT بمفتاح RSA حقيقي (512 بت — تصغير معلن) وتفحص الشروط اللي المتصفح بيفحصها.',
    en: 'Certificate Transparency (RFC 6962) fixes blind trust in CAs: if a CA issues a forged certificate for your domain, you would never know. The fix: every certificate must be logged in public logs, each log returns an SCT (a signature over the certificate hash, a timestamp and the log id), and the browser rejects a certificate without a valid SCT from a trusted log. The result is that issuance becomes visible and auditable, and a misissued certificate gets noticed. Browsers accept an SCT from a trusted log within a set age, or with an inclusion proof in a Merkle tree (station 73). This station signs SCTs with a real RSA key (512-bit — a stated reduction) and checks the conditions a browser checks.'
  },
  tryThis: { ar: '<b>جرّب:</b> شيل الـSCT: المتصفح بيرفض. وقّع SCT بمفتاح سجل غير موثوق: يرفض. خلي الشهادة قديمة من غير إثبات إدراج: يرفض.', en: '<b>Try this:</b> drop the SCT and the browser refuses. Sign it with an untrusted log key and it refuses. Make the certificate old with no inclusion proof and it refuses again.' },
  schematic: false,
  source: { label: 'RFC 6962 (Certificate Transparency v1); Chrome CT policy', url: 'https://www.rfc-editor.org/rfc/rfc6962' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var logKey = CR.rsaKeygen(256), otherKey = CR.rsaKeygen(256);
    var HOST = 'bank.example', ISSUER = 'Some CA';
    var cert = JSON.stringify({ s: HOST, i: ISSUER, nb: '2026-11-01', na: '2027-11-01' });
    var certHash = CR.sha256(CR.utf8(cert));
    var mode = 0; // 0 سليم، 1 بدون SCT، 2 سجل غير موثوق، 3 قديم بدون إدراج
    var TS_NOW = Date.UTC(2026, 11, 26), TS_OLD = Date.UTC(2026, 5, 1);

    var mV = api.metric({ label: { ar: 'قرار المتصفح', en: 'Browser' } });
    var mSct = api.metric({ label: { ar: 'الـSCT', en: 'SCT' } });

    function sctBody(ts) { return CR.b64url(certHash) + '|' + ts + '|log-2026'; }
    function build() {
      if (mode === 1) return null;
      var ts = mode === 3 ? TS_OLD : TS_NOW;
      var k = mode === 2 ? otherKey : logKey;
      return { ts: ts, sig: CR.rsaSign(sctBody(ts), k.d, k.n) };
    }
    function check() {
      var sct = build();
      if (!sct) return { ok: false, why: api.t('مفيش SCT: الشهادة مش مسجلة', 'no SCT: the certificate is not logged') };
      var sigOk = CR.rsaVerify(sctBody(sct.ts), sct.sig, logKey.e, logKey.n);
      if (!sigOk) return { ok: false, why: api.t('الـSCT موقّع بمفتاح سجل غير موثوق', 'the SCT is signed by an untrusted log key') };
      var ageDays = Math.round((TS_NOW - sct.ts) / 86400000);
      if (ageDays > 90) return { ok: false, why: api.t('عمر الشهادة ' + ageDays + ' يوم من غير إثبات إدراج', 'certificate is ' + ageDays + ' days old with no inclusion proof') };
      return { ok: true, why: api.t('SCT صالح من سجل موثوق، والعمر ' + ageDays + ' يوم', 'valid SCT from a trusted log, age ' + ageDays + ' days') };
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'حالة الشهادة', en: 'Certificate case' }, value: '0',
      options: [
        { value: '0', label: { ar: 'سليمة', en: 'clean' } },
        { value: '1', label: { ar: 'بدون SCT', en: 'no SCT' } },
        { value: '2', label: { ar: 'سجل غير موثوق', en: 'untrusted log' } },
        { value: '3', label: { ar: 'قديمة', en: 'stale' } }
      ],
      onchange: function (v) { mode = parseInt(v, 10); draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الفكرة:</b> السجل بيحوّل «أثق في الـCA» لـ«أرصد كل إصدار». الشهادة المزوّرة بتبقى موجودة في سجل عام، وأي مراقب للنطاق بيلاحظها.',
      '<b>The idea:</b> the log turns "I trust the CA" into "I watch every issuance". A forged certificate ends up in a public log and any domain monitor can spot it.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var c = check(), sct = build();
      CU.label(ctx, api.t('الشهادة: ', 'certificate: ') + HOST + api.t(' من ', ' from ') + ISSUER, x, y, '#93a6c0', { size: 10 }); y += 18;
      CU.label(ctx, 'SHA-256(cert) = ' + CR.hex(certHash).slice(0, 24) + '…', x, y, '#5d708c', { size: 9 }); y += 20;
      CU.label(ctx, sct ? 'SCT: ts=' + new Date(sct.ts).toISOString().slice(0, 10) + ' , log=log-2026 , sig=' + sct.sig.toString(16).slice(0, 18) + '…'
        : api.t('SCT: غايب', 'SCT: absent'), x, y, sct ? '#9a8cf8' : '#ef6472', { size: 10 }); y += 22;
      CU.label(ctx, (c.ok ? '✓ ' : '✗ ') + c.why, x, y, c.ok ? '#5bd97a' : '#ef6472', { size: 11 }); y += 24;
      CU.label(ctx, api.t('إثبات الإدراج في شجرة ميركل موجود في محطة 73.', 'The Merkle inclusion proof lives in station 73.'), x, y, '#5d708c', { size: 9 });
      mV.set(c.ok ? api.t('يقبل', 'accept') : api.t('يرفض', 'reject'));
      mSct.set(sct ? (mode === 2 ? api.t('مزيّف', 'forged') : api.t('موجود', 'present')) : api.t('غايب', 'absent'));
    }

    api.setTakeaway(api.t(
      'الشفافية مش بديل عن الشهادات، ده رقابة عليها: كل إصدار مرئي، والتزوير بيبان بدل ما يفضل مخفي لسنين.',
      'Transparency does not replace certificates, it audits them: every issuance is visible, so a misissue is seen instead of hiding for years.'));
    draw();
    api.anim(function () { draw(); });
  }
});
