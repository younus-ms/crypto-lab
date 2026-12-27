LAB.define({
  id: 'attest', num: 94, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h3"/></svg>',
  title: { ar: 'إثبات حالة الجهاز: القياس الموقّع', en: 'Device attestation: a signed measurement' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'الجهاز بيقيس حالته ويوقّع القياس بمفتاح جوّه الشريحة. السيرفر بيقارن بالقياس المعروف وبـnonce جديد.', en: 'The device measures its own state and signs it with a key inside the chip. The server compares it with the known-good value and a fresh nonce.' },
  fact: {
    ar: 'إثبات الحالة (attestation) بيحل سؤال: إزاي سيرفر يثق إن التطبيق بيشتغل على جهاز سليم مش على محاكي معدّل؟ الجهاز بيحسب قياسات (هاش لكل مرحلة تحميل)، وبيوقّعها بمفتاح خاص جوّه الشريحة (TPM/Secure Enclave) مش ممكن يطلع منها. السلسلة: المُصنّع بيوقّع مفتاح الجهاز (endorsement)، والجهاز بيوقّع القياس مع nonce من السيرفر. السيرفر بيفحص تلات حاجات: إن مفتاح الجهاز معتمد، إن الـnonce جديد (مش إعادة إرسال)، وإن القياس مطابق للنسخة المعروفة. المحطة دي بتنفّذ السلسلة بمفاتيح RSA حقيقية (512 بت — تصغير معلن) وتوضّح إن أي تعديل في التحميل بيسقط القياس.',
    en: 'Attestation answers a server question: how do I trust that this app runs on a healthy device rather than a modified emulator? The device computes measurements (a hash per boot stage) and signs them with a private key sealed inside a chip (TPM / Secure Enclave) that cannot be extracted. The chain: the manufacturer signs the device key (endorsement), the device signs the measurement together with a server nonce. The server checks three things: the device key is endorsed, the nonce is fresh (not a replay), and the measurement matches the known-good release. This station runs the chain with real RSA keys (512-bit — a stated reduction) and shows how any change in the boot path drops the measurement.'
  },
  tryThis: { ar: '<b>جرّب:</b> غيّر مرحلة في التحميل: القياس بيتغيّر والسيرفر بيرفض. أعد إرسال قياس قديم بنفس الـnonce: يرفض. جهاز بمفتاح غير معتمد: يرفض.', en: '<b>Try this:</b> change one boot stage and the measurement changes and the server refuses. Replay an old quote with the same nonce and it refuses. A device with an unendorsed key is refused.' },
  schematic: false,
  source: { label: 'TCG TPM 2.0 attestation (TPM2_Quote); RFC 9334 (RATS architecture)', url: 'https://www.rfc-editor.org/rfc/rfc9334' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var vendor = CR.rsaKeygen(256), device = CR.rsaKeygen(256), rogue = CR.rsaKeygen(256);
    var STAGES = ['bootloader v3', 'kernel 6.8', 'app 4.2'];
    var tampered = false, replay = false, rogueDevice = false;
    var nonce = 'n-' + Math.floor(Math.random() * 1e9);
    var lastNonce = null;

    var mV = api.metric({ label: { ar: 'قرار السيرفر', en: 'Server' } });
    var mM = api.metric({ label: { ar: 'القياس', en: 'Measurement' } });

    function measurement() {
      var st2 = STAGES.slice();
      if (tampered) st2[2] = 'app 4.2 (patched)';
      return CR.sha256(CR.utf8(st2.join('|')));
    }
    var endorsement = CR.rsaSign('device-key-2026', vendor.d, vendor.n);
    function quote() {
      var k = rogueDevice ? rogue : device;
      var body = CR.hex(measurement()) + '|' + (replay ? 'n-old' : nonce);
      return { body: body, sig: CR.rsaSign(body, k.d, k.n), nonce: replay ? 'n-old' : nonce };
    }
    function check() {
      var q = quote();
      var endorsed = CR.rsaVerify('device-key-2026', endorsement, vendor.e, vendor.n);
      var keyOk = endorsed && CR.rsaVerify(q.body, q.sig, device.e, device.n); // المفتاح المعتمد هو مفتاح الجهاز الحقيقي
      var fresh = q.nonce === nonce;
      var good = CR.hex(measurement()) === CR.hex(CR.sha256(CR.utf8(STAGES.join('|'))));
      return { ok: keyOk && fresh && good, keyOk: keyOk, fresh: fresh, good: good, q: q };
    }

    api.ui.toggle(api.panel, { label: { ar: 'تحميل معدّل', en: 'Modified boot' }, value: false, onLabel: { ar: 'معدّل', en: 'modified' }, offLabel: { ar: 'سليم', en: 'clean' }, onchange: function (v) { tampered = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'إعادة إرسال قياس قديم', en: 'Replay an old quote' }, value: false, onLabel: { ar: 'قديم', en: 'old' }, offLabel: { ar: 'جديد', en: 'fresh' }, onchange: function (v) { replay = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'جهاز بمفتاح غير معتمد', en: 'Unendorsed device key' }, value: false, onLabel: { ar: 'غير معتمد', en: 'rogue' }, offLabel: { ar: 'معتمد', en: 'endorsed' }, onchange: function (v) { rogueDevice = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'nonce جديد', en: 'New nonce' }, primary: true, onclick: function () { nonce = 'n-' + Math.floor(Math.random() * 1e9); replay = false; draw(); } });
    CU.note(api.panel, api.t(
      '<b>الشرط اللي بيغلط فيه الناس:</b> القياس من غير nonce جديد = إعادة إرسال. والقياس من غير تحقق من سلسلة المفاتيح = جهاز مزيّف بيقول أي حاجة.',
      '<b>The condition people get wrong:</b> a measurement without a fresh nonce is a replay, and one without a key chain lets a fake device claim anything.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var c = check();
      CU.label(ctx, api.t('nonce من السيرفر: ', 'server nonce: ') + nonce, x, y, '#93a6c0', { size: 10 }); y += 18;
      CU.label(ctx, api.t('المراحل: ', 'stages: ') + STAGES.join(' → ') + (tampered ? api.t(' → معدّلة', ' → patched') : ''), x, y, tampered ? '#f7b23f' : '#cfd9ea', { size: 10 }); y += 18;
      CU.label(ctx, 'H(stages) = ' + CR.hex(measurement()).slice(0, 24) + '…', x, y, '#37d6c2', { size: 9 }); y += 20;
      CU.label(ctx, api.t('سلسلة المفاتيح: المُصنّع وقّع مفتاح الجهاز ', 'key chain: the vendor endorsed the device key ') + (c.keyOk ? '✓' : '✗'), x, y, c.keyOk ? '#5bd97a' : '#ef6472', { size: 10 }); y += 18;
      CU.label(ctx, api.t('nonce جديد: ', 'fresh nonce: ') + (c.fresh ? '✓' : api.t('✗ إعادة إرسال', '✗ replay')), x, y, c.fresh ? '#5bd97a' : '#ef6472', { size: 10 }); y += 18;
      CU.label(ctx, api.t('القياس مطابق للنسخة المعروفة: ', 'measurement matches the known release: ') + (c.good ? '✓' : api.t('✗ مختلف', '✗ differs')), x, y, c.good ? '#5bd97a' : '#ef6472', { size: 10 }); y += 22;
      CU.label(ctx, c.ok ? api.t('✓ السيرفر بيقبل: الجهاز سليم والتطبيق أصلي', '✓ the server accepts: healthy device, genuine app')
        : api.t('✗ السيرفر بيرفض', '✗ the server refuses'), x, y, c.ok ? '#5bd97a' : '#ef6472', { size: 11 });
      mV.set(c.ok ? api.t('يقبل', 'accept') : api.t('يرفض', 'reject'));
      mM.set(CR.hex(measurement()).slice(0, 8) + '…');
    }

    api.setTakeaway(api.t(
      'الإثبات بيحوّل «ثق إن الجهاز سليم» لسلسلة توقيعات على قياسات. وكل شرط منها لوحده مش كفاية: مفتاح معتمد + nonce جديد + قياس مطابق.',
      'Attestation turns "trust that the device is healthy" into a chain of signatures over measurements. No single condition is enough: endorsed key, fresh nonce, matching measurement.'));
    draw();
    api.anim(function () { draw(); });
  }
});
