LAB.define({
  id: 'multisig', num: 98, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M8 12h8M12 8v8"/></svg>',
  title: { ar: 'توقيع 2 من 3: المحفظة اللي محتاجة اتفاق', en: '2-of-3 signing: the wallet that needs agreement' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'سياسة محفظة: أي تحويل لازم توقيعين من تلاتة. المحطة دي بتحسب التوقيعات الحقيقية وبتفحص السياسة، وبتوريك إن توقيع واحد مش كفاية.', en: 'A wallet policy: any transfer needs two signatures out of three. This station computes real signatures, checks the policy, and shows that one signature is not enough.' },
  fact: {
    ar: 'المحافظ متعددة التوقيع بتحمي المفتاح من الفقدان والسرقة في نفس الوقت: توقيعين من تلاتة يعني لو ضاع مفتاح واحد لسه تقدر توقّع، ولو اتسرق مفتاح واحد لوحده مش يقدر يحرّك حاجة. المحطة دي بتستخدم RSA حقيقي بمفتاح 640 بت — مصغّر للسرعة زي محطة 33، والتوقيع نفسه PKCS#1 v1.5 على SHA-256 — وتلات مفاتيح مستقلة، والسياسة بتتحقق في الكود: بتعد التوقيعات الصحيحة وبتقارنها بالحد. مهم توضيح: دي «توقيعات متعددة» (multisig) — كل توقيع مستقل ومربوط بالمفتاح بتاعه — مش «توقيع عتبة» (threshold) اللي فيه مفتاح واحد متقسّم ومجموع أي k حصص بيعمل توقيع واحد (محطة 14 بتشرح تقسيم المفتاح، ومحطة 23 Schnorr). الأولى أبسط وأسهل تدقيق، والتانية بتخفي عدد الموقّعين وبتوفّر مساحة.',
    en: 'Multisignature wallets protect a key against loss and theft at once: two of three means losing one key still leaves you able to sign, while stealing one key alone moves nothing. This station uses real RSA at 640-bit keys, reduced for speed like station 33, with the signature itself PKCS#1 v1.5 over SHA-256, plus three independent keys, and the policy check runs in code: it counts valid signatures and compares against the threshold. One clarification matters: these are multisignatures, each independent and bound to its own key, not threshold signatures where one key is split and any k shares produce a single signature (station 14 explains key splitting, station 23 Schnorr). The first is simpler to audit; the second hides the signer count and saves space.'
  },
  tryThis: { ar: '<b>جرّب:</b> وقّع بمفتاح واحد بس واضغط تحقق — هيترفض. بعدين ضيف المفتاح التالت — هيقبل. وجرّب توقيع من مفتاح مش من الأعضاء.', en: '<b>Try this:</b> sign with just one key and verify: rejected. Add the third key: accepted. Then try a signature from a key that is not a member.' },
  schematic: false,
  source: { label: 'RFC 8017 (PKCS#1 v1.5 signatures); m-of-n policy as in Bitcoin multisig (described, not copied)', url: 'https://www.rfc-editor.org/rfc/rfc8017' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var KEYS = [], i;
    // مفاتيح RSA بـ640 بت (320 بت لكل عامل) — مصغّرة للسرعة، والتوقيع نفسه PKCS#1 v1.5 على SHA-256
    for (i = 0; i < 3; i++) KEYS.push(CR.rsaKeygen(320));
    var OUTSIDER = CR.rsaKeygen(320);
    var MSG = 'transfer 250 EGP to account 4471';
    var sigs = [null, null, null];
    var outsiderSig = null;
    var lastVerdict = null;
    var log = [];

    api.ui.button(api.panel, { label: { ar: 'وقّع بالمفتاح 1', en: 'Sign with key 1' }, onclick: function () { signWith(0); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع بالمفتاح 2', en: 'Sign with key 2' }, onclick: function () { signWith(1); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع بالمفتاح 3', en: 'Sign with key 3' }, onclick: function () { signWith(2); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع بمفتاح غريب', en: 'Sign with an outsider key' }, onclick: function () {
      outsiderSig = CR.rsaSign(MSG, OUTSIDER.d, OUTSIDER.n);
      log.push({ kind: 'sign', who: api.t('غريب', 'outsider'), t: Date.now() });
      draw();
    } });
    var btnV = api.ui.button(api.panel, { label: { ar: 'تحقق من السياسة (2 من 3)', en: 'Verify the policy (2 of 3)' }, primary: true, onclick: function () { verify(); } });
    api.ui.button(api.panel, { label: { ar: 'مسح', en: 'Clear' }, onclick: function () {
      sigs = [null, null, null]; outsiderSig = null; lastVerdict = null; log = []; draw();
    } });

    var mV = api.metric({ label: { ar: 'توقيعات صحيحة', en: 'valid signatures' } });
    var mP = api.metric({ label: { ar: 'السياسة', en: 'policy' } });

    function signWith(idx) {
      sigs[idx] = CR.rsaSign(MSG, KEYS[idx].d, KEYS[idx].n);
      log.push({ kind: 'sign', who: api.t('مفتاح ', 'key ') + (idx + 1), t: Date.now() });
      draw();
    }

    function verify() {
      var valid = 0, details = [], j;
      for (j = 0; j < 3; j++) {
        if (!sigs[j]) { details.push({ who: j + 1, ok: false, why: api.t('مفيش توقيع', 'no signature') }); continue; }
        var ok = CR.rsaVerify(MSG, sigs[j], KEYS[j].e, KEYS[j].n);
        if (ok) valid++;
        details.push({ who: j + 1, ok: ok, why: ok ? api.t('صحيح', 'valid') : api.t('توقيع تالف', 'bad signature') });
      }
      var outOk = outsiderSig ? CR.rsaVerify(MSG, outsiderSig, OUTSIDER.e, OUTSIDER.n) : null;
      lastVerdict = {
        valid: valid, details: details,
        outsider: outOk === null ? null : (outOk ? api.t('توقيع صحيح لكن المفتاح مش عضو — مرفوض', 'valid signature but the key is not a member: rejected') : api.t('توقيع تالف', 'bad signature')),
        pass: valid >= 2
      };
      log.push({ kind: 'verify', who: lastVerdict.pass ? api.t('مقبول', 'accepted') : api.t('مرفوض', 'rejected'), t: Date.now() });
      mV.set(valid + ' / 3');
      mP.set(lastVerdict.pass ? api.t('مقبولة', 'satisfied') : api.t('مرفوضة', 'rejected'));
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h, j;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 30;
      CU.label(ctx, api.t('الرسالة الموقّعة: ', 'signed message: ') + MSG, x, y, '#93a6c0', { size: 10 }); y += 22;
      var bw = (w - 2 * x - 20) / 3;
      for (j = 0; j < 3; j++) {
        var bx = x + j * (bw + 10), by = y;
        var d = lastVerdict ? lastVerdict.details[j] : null;
        var col = !sigs[j] ? 'rgba(120,140,170,0.25)' : (d && !d.ok ? '#e2564a' : '#37d6c2');
        CU.box(ctx, bx, by, bw, 74, null, col, 8);
        CU.label(ctx, api.t('المفتاح ', 'key ') + (j + 1), bx + 10, by + 20, '#cfd9ea', { size: 10 });
        CU.label(ctx, sigs[j] ? api.t('موقّع', 'signed') : api.t('فاضي', 'empty'), bx + 10, by + 40, sigs[j] ? '#37d6c2' : '#5d708c', { size: 10 });
        if (d) CU.label(ctx, d.why, bx + 10, by + 60, d.ok ? '#37d6c2' : '#e2564a', { size: 9 });
      }
      y += 86;
      if (outsiderSig) {
        CU.label(ctx, api.t('توقيع الغريب: ', 'outsider signature: ') + (lastVerdict && lastVerdict.outsider ? lastVerdict.outsider : api.t('اتحسب، لسه متحققش', 'computed, not yet checked')), x, y, '#9a8cf8', { size: 9 });
        y += 20;
      }
      if (lastVerdict) {
        CU.label(ctx, lastVerdict.pass ? api.t('✓ السياسة اتحققت: 2 توقيع صحيح على الأقل — التحويل مسموح', '✓ policy satisfied: at least 2 valid signatures, transfer allowed') : api.t('✗ السياسة مرفوضة: أقل من توقيعين صحيحين', '✗ policy rejected: fewer than two valid signatures'), x, y, lastVerdict.pass ? '#37d6c2' : '#e2564a', { size: 11 });
        y += 20;
        CU.label(ctx, api.t('التوقيعات متحدة على نفس الرسالة — لو الرسالة اتغيرت كلهم بيسقطوا مرة واحدة.', 'All signatures bind the same message: change the message and every one of them fails at once.'), x, y, '#8ea0bb', { size: 9 });
        y += 20;
      }
      CU.label(ctx, api.t('السجل:', 'log:'), x, y, '#5d708c', { size: 9 }); y += 16;
      for (j = Math.max(0, log.length - 3); j < log.length; j++) {
        CU.label(ctx, '· ' + log[j].who + ' (' + (log[j].kind === 'sign' ? api.t('توقيع', 'sign') : api.t('تحقق', 'verify')) + ')', x + 8, y, '#7f92ae', { size: 9 });
        y += 14;
      }
    }

    api.setTakeaway(api.t(
      'السياسة هي اللي بتحدد الأمان، مش الخوارزمية. وتوقيع صحيح من مفتاح مش عضو بيترفض لأن العضوية جزء من التحقق، مش لإن التوقيع غلط.',
      'The policy decides security, not the algorithm. A valid signature from a non-member key is rejected because membership is part of verification, not because the signature is wrong.'));
    draw();
    api.anim(function () { draw(); });
  }
});
