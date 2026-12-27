LAB.define({
  id: 'certcheck', num: 79, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 9h8M8 13h8M8 17h5"/></svg>',
  title: { ar: 'التحقق من الشهادة: ست شروط، مش توقيع واحد', en: 'Certificate checks: six conditions, not one signature' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'المتصفح بيفحص السلسلة والتواريخ والاسم وحق الوسيط في التوقيع والإلغاء. أي شرط بيسقط = اتصال مرفوض.', en: 'The browser checks the chain, the dates, the name, the intermediate right to sign and revocation. Any failed condition rejects the connection.' },
  fact: {
    ar: 'الشهادة بيانات موقّعة: الاسم، النطاق، مدة الصلاحية، ومن له حق التوقيع (CA:true). التحقق مش «التوقيع صح وبس»، ده ست شروط: (١) توقيع كل حلقة على اللي بعدها بمفتاح عام حقيقي، (٢) الجذر ضمن المخزون الموثوق، (٣) التاريخ الحالي داخل المدة، (٤) اسم النطاق مطابق للـSAN، (٥) الوسيط CA:true وله حق التوقيع، (٦) مش مسحوبة (CRL/OCSP). الأخطاء الشائعة في التطبيقات: قبول شهادة منتهية، تجاهل مطابقة الاسم، أو قبول سلسلة ناقصة. المحطة دي بتوقّع سلسلة من تلات شهادات بمفاتيح RSA حقيقية (512 بت — تصغير معلن في المحطة وفي SOURCES.md) وبتحسب الشروط الستة فعليًا.',
    en: 'A certificate is signed data: name, domain, validity window, and whether the holder may sign other certificates (CA:true). Validation is not "the signature is valid"; it is six conditions: (1) each link signed by the next one\'s real public key, (2) the root is in the trust store, (3) the current time sits inside the window, (4) the hostname matches the SAN, (5) the intermediate is CA:true and allowed to sign, (6) the certificate is not revoked (CRL/OCSP). The classic application bugs are accepting an expired certificate, skipping the hostname match, or accepting an incomplete chain. This station signs a three-certificate chain with real RSA keys (512-bit — a reduction stated in the station and in SOURCES.md) and evaluates all six conditions live.'
  },
  tryThis: { ar: '<b>جرّب:</b> عطّل شرط واحد في كل مرة وشوف الاتصال بيرفض. الحالة الأخطر هي «الوسيط مش CA»: التوقيع سليم، لكن الشهادة مش من حقها توقّع.', en: '<b>Try this:</b> break one condition at a time and watch the connection get rejected. The subtlest case is the non-CA intermediate: the signature is fine, but that certificate had no right to sign.' },
  schematic: false,
  source: { label: 'RFC 5280 (X.509 path validation); CA/Browser Forum Baseline Requirements', url: 'https://www.rfc-editor.org/rfc/rfc5280' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var flags = { expired: false, wrongName: false, notCA: false, badSig: false, revoked: false };
    var NOW = Date.UTC(2026, 11, 26);
    var LEAF_NB = Date.UTC(2026, 0, 1), LEAF_NA = Date.UTC(2027, 0, 1);
    var HOST = 'lab.example.com';

    var mPass = api.metric({ label: { ar: 'شروط ناجحة', en: 'Checks passed' } });
    var mVerdict = api.metric({ label: { ar: 'القرار', en: 'Verdict' } });

    // مفاتيح حقيقية للجذر والوسيط
    var root = CR.rsaKeygen(256), inter = CR.rsaKeygen(256);
    function tbs(o) { return JSON.stringify(o); }
    var interBody = { subject: 'Instinct Intermediate CA', issuer: 'Instinct Root CA', notBefore: '2026-01-01', notAfter: '2031-01-01', ca: true, san: '' };
    var leafBody = { subject: 'lab.example.com', issuer: 'Instinct Intermediate CA', notBefore: '2026-01-01', notAfter: '2027-01-01', ca: false, san: HOST };
    var interSig = CR.rsaSign(tbs(interBody), root.d, root.n);
    var leafSig = CR.rsaSign(tbs(leafBody), inter.d, inter.n);

    api.ui.toggle(api.panel, { label: { ar: 'الشهادة منتهية', en: 'Certificate expired' }, value: false, onLabel: { ar: 'منتهية', en: 'expired' }, offLabel: { ar: 'سارية', en: 'valid' }, onchange: function (v) { flags.expired = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'اسم الموقع مختلف', en: 'Hostname mismatch' }, value: false, onLabel: { ar: 'مختلف', en: 'mismatch' }, offLabel: { ar: 'مطابق', en: 'match' }, onchange: function (v) { flags.wrongName = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'الوسيط مش CA', en: 'Intermediate not CA' }, value: false, onLabel: { ar: 'مش CA', en: 'not CA' }, offLabel: { ar: 'CA', en: 'CA' }, onchange: function (v) { flags.notCA = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'تلاعب في توقيع الوسيط', en: 'Tampered intermediate signature' }, value: false, onLabel: { ar: 'متلاعب', en: 'tampered' }, offLabel: { ar: 'سليم', en: 'intact' }, onchange: function (v) { flags.badSig = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'الشهادة مسحوبة', en: 'Certificate revoked' }, value: false, onLabel: { ar: 'مسحوبة', en: 'revoked' }, offLabel: { ar: 'نظيفة', en: 'clean' }, onchange: function (v) { flags.revoked = v; draw(); } });
    CU.note(api.panel, api.t(
      '<b>الترتيب مهم:</b> التحقق بيبدأ من الجذر في المخزون الموثوق وينزل، وكل شرط مستقل. أي شرط فاشل معناه رفض، مهما كان الباقي سليم.',
      '<b>Order matters:</b> validation starts from a trusted root and walks down, and every condition stands on its own. Any failure means rejection, however clean the rest looks.'));

    function checks() {
      var out = [];
      var sig = flags.badSig ? (interSig ^ 1n) : interSig;
      out.push({ k: api.t('توقيع الجذر على الوسيط', 'root signed the intermediate'), ok: CR.rsaVerify(tbs(interBody), sig, root.e, root.n) });
      out.push({ k: api.t('توقيع الوسيط على الورقة', 'intermediate signed the leaf'), ok: CR.rsaVerify(tbs(leafBody), leafSig, inter.e, inter.n) });
      var t = flags.expired ? Date.UTC(2027, 6, 1) : NOW;
      out.push({ k: api.t('التاريخ داخل المدة', 'current time inside the window'), ok: t >= LEAF_NB && t <= LEAF_NA });
      out.push({ k: api.t('اسم النطاق مطابق', 'hostname matches the SAN'), ok: !flags.wrongName && leafBody.san === HOST });
      out.push({ k: api.t('الوسيط CA:true', 'intermediate is CA:true'), ok: !flags.notCA && interBody.ca === true });
      out.push({ k: api.t('مش مسحوبة', 'not revoked'), ok: !flags.revoked });
      return out;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, api.t('السلسلة: جذر موثوق ← وسيط ← ', 'chain: trusted root → intermediate → ') + HOST, x, y, '#93a6c0', { size: 11 });
      y += 20;
      var bw = (w - 2 * x - 40) / 3, bh = 44;
      var names = [api.t('الجذر (مخزون)', 'root (store)'), api.t('الوسيط', 'intermediate'), HOST];
      var cols = ['#f7b23f', '#37d6c2', '#9a8cf8'];
      for (i = 0; i < 3; i++) {
        var bx = x + i * (bw + 20);
        ctx.fillStyle = 'rgba(147,166,192,0.07)';
        ctx.strokeStyle = cols[i]; ctx.lineWidth = 1.1;
        ctx.beginPath(); ctx.rect(bx, y, bw, bh); ctx.fill(); ctx.stroke();
        CU.label(ctx, names[i], bx + 8, y + 18, cols[i], { size: 10 });
        CU.label(ctx, i < 2 ? api.t('بيوقّع اللي بعده', 'signs the next') : api.t('موقّعة من الوسيط', 'signed by intermediate'), bx + 8, y + 33, '#5d708c', { size: 8 });
        if (i < 2) {
          ctx.strokeStyle = 'rgba(147,166,192,0.45)';
          ctx.beginPath(); ctx.moveTo(bx + bw + 3, y + bh / 2); ctx.lineTo(bx + bw + 16, y + bh / 2); ctx.stroke();
          ctx.beginPath(); ctx.moveTo(bx + bw + 12, y + bh / 2 - 3); ctx.lineTo(bx + bw + 16, y + bh / 2); ctx.lineTo(bx + bw + 12, y + bh / 2 + 3); ctx.stroke();
        }
      }
      y += bh + 24;
      var cs = checks(), pass = 0;
      for (i = 0; i < cs.length; i++) {
        if (cs[i].ok) pass++;
        CU.label(ctx, (cs[i].ok ? '✓  ' : '✗  ') + cs[i].k, x, y, cs[i].ok ? '#5bd97a' : '#ef6472', { size: 11 });
        y += 18;
      }
      y += 6;
      var all = pass === cs.length;
      CU.label(ctx, all ? api.t('✓ الاتصال مقبول: ٦/٦ شروط', '✓ connection accepted: 6/6 checks')
        : api.t('✗ الاتصال مرفوض: ' + pass + '/6 شروط', '✗ connection rejected: ' + pass + '/6 checks'), x, y, all ? '#5bd97a' : '#ef6472', { size: 12 });
      mPass.set(pass + '/6');
      mVerdict.set(all ? api.t('مقبول', 'accept') : api.t('مرفوض', 'reject'));
    }

    api.setTakeaway(api.t(
      'الشهادة توقيع على بيانات، والتحقق مجموعة شروط. لو التطبيق بيقبل توقيع صحيح وبس، فهو ثغرة: شهادة منتهية أو باسم تاني أو وسيط مش CA كلها توقيعاتها سليمة.',
      'A certificate is a signature over data, and validation is a set of conditions. An app that only checks "signature valid" is a hole: an expired certificate, a wrong hostname or a non-CA intermediate all carry valid signatures.'));
    draw();
    api.anim(function () { draw(); });
  }
});
