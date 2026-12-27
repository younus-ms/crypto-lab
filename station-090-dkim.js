LAB.define({
  id: 'dkim', num: 90, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>',
  title: { ar: 'DKIM: توقيع البريد على السلك', en: 'DKIM: a signature that rides with the email' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'المرسل بيوقّع هاش الجسم ورؤوس مختارة بمفتاحه الخاص، والمستقبل بيتحقق من DNS. تغيير حرف واحد بيكسر التوقيع.', en: 'The sender signs a body hash plus chosen headers with its private key; the receiver checks against DNS. One changed character breaks it.' },
  fact: {
    ar: 'DKIM (RFC 6376) بيوقّع البريد من غير ما يعتمد على المسار: المرسل بيحسب هاش SHA-256 للجسم بعد التوحيد (canonicalization)، وبيحط الرؤوس المختارة (From, To, Subject, body-hash) في بلوك واحد، وبيوقّع البلوك بمفتاحه الخاص RSA. التوقيع بيتحط في رأس DKIM-Signature مع المفتاح العام منشور في DNS على selector._domainkey.domain. المستقبل بيعيد الحساب ويقارن. ده بيمنع تعديل الرسالة في الطريق، لكنه مايمنعش انتحال اسم المرسل نفسه لو النطاق مش محمي بـSPF/DMARC. المحطة دي بتوقّع رسالة بمفتاح RSA حقيقي (512 بت — تصغير معلن في المحطة وفي SOURCES.md) وتستخدم base64url في العرض بدل base64.',
    en: 'DKIM (RFC 6376) signs mail without trusting the path: the sender hashes the body with SHA-256 after canonicalization, puts chosen headers (From, To, Subject, body-hash) into one block, and signs that block with its RSA private key. The signature sits in a DKIM-Signature header whose public key is published in DNS at selector._domainkey.domain. The receiver recomputes and compares. This stops modification in transit, but it does not stop someone claiming your domain unless SPF/DMARC protect it. This station signs a message with a real RSA key (512-bit — a reduction stated here and in SOURCES.md) and shows base64url instead of base64.'
  },
  tryThis: { ar: '<b>جرّب:</b> عدّل حرف في الجسم: هاش الجسم بيتغيّر والتوقيع بيسقط. بعدين عدّل الـSubject: التوقيع بيسقط لأن الرأس موقّع.', en: '<b>Try this:</b> change one character in the body: the body hash changes and the signature fails. Then change the Subject: the signature fails because that header is signed.' },
  schematic: false,
  source: { label: 'RFC 6376 (DKIM Signatures); RFC 8301 (SHA-256 only)', url: 'https://www.rfc-editor.org/rfc/rfc6376' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var key = CR.rsaKeygen(256), n = key.n, e = key.e, d = key.d;
    var FROM = 'alice@example.com', TO = 'bob@example.org';
    var SUBJ = 'فاتورة ديسمبر', BODY = 'المبلغ 1200 جنيه، الاستحقاق 31 ديسمبر.';
    var state = { bodyEdit: false, subjEdit: false };

    var mBody = api.metric({ label: { ar: 'هاش الجسم', en: 'Body hash' } });
    var mV = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });

    function body() { return state.bodyEdit ? BODY.replace('1200', '9200') : BODY; }
    function subject() { return state.subjEdit ? SUBJ + ' (عاجل)' : SUBJ; }
    function bh() { return CR.b64url(CR.sha256(CR.utf8(body()))); }
    // البلوك الموقّع: الرؤوس المختارة + هاش الجسم
    function signedBlock() { return 'from:' + FROM + '\nto:' + TO + '\nsubject:' + subject() + '\nbh:' + bh(); }

    function verify() {
      // المستقبل بيعيد الحساب من الرسالة اللي وصلته، ويقارن بالتوقيع
      var incomingBody = body();
      var incomingBlock = signedBlock();
      return { okBody: CR.b64url(CR.sha256(CR.utf8(incomingBody))) === sigBh, okSig: CR.rsaVerify(incomingBlock, sig, e, n) };
    }
    var sig = null, sigBh = null;
    function sign() { sigBh = bh(); sig = CR.rsaSign(signedBlock(), d, n); draw(); }

    api.ui.toggle(api.panel, { label: { ar: 'عدّل حرف في الجسم', en: 'Edit the body' }, value: false, onLabel: { ar: 'معدّل', en: 'edited' }, offLabel: { ar: 'أصلي', en: 'original' }, onchange: function (v) { state.bodyEdit = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'عدّل الـSubject', en: 'Edit the Subject' }, value: false, onLabel: { ar: 'معدّل', en: 'edited' }, offLabel: { ar: 'أصلي', en: 'original' }, onchange: function (v) { state.subjEdit = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'وقّع من جديد', en: 'Sign again' }, primary: true, onclick: sign });
    CU.note(api.panel, api.t(
      '<b>اللي بيحميه DKIM:</b> التعديل في الطريق. اللي مايحميهوش: انتحال النطاق نفسه — ده شغل SPF وDMARC وسياسة النطاق.',
      '<b>What DKIM protects:</b> modification in transit. What it does not: someone claiming your domain — that is SPF, DMARC and domain policy.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var v = verify();
      CU.label(ctx, 'From: ' + FROM + '   To: ' + TO, x, y, '#93a6c0', { size: 10 }); y += 18;
      CU.label(ctx, 'Subject: ' + subject(), x, y, state.subjEdit ? '#f7b23f' : '#cfd9ea', { size: 10 }); y += 18;
      CU.label(ctx, api.t('الجسم: ', 'body: ') + body(), x, y, state.bodyEdit ? '#f7b23f' : '#cfd9ea', { size: 10 }); y += 22;
      CU.label(ctx, 'DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1;', x, y, '#5d708c', { size: 9 }); y += 15;
      CU.label(ctx, '   bh=' + (sigBh || '').slice(0, 28) + '…   b=' + (sig ? sig.toString(16).slice(0, 20) : '') + '…', x, y, '#5d708c', { size: 9 }); y += 24;
      CU.label(ctx, api.t('المستقبل بيعيد حساب هاش الجسم: ', 'receiver recomputes the body hash: ') + (v.okBody ? api.t('✓ مطابق', '✓ matches') : api.t('✗ مختلف', '✗ differs')), x, y, v.okBody ? '#5bd97a' : '#ef6472', { size: 10 }); y += 18;
      CU.label(ctx, api.t('وتحقق التوقيع على البلوك: ', 'and verifies the block signature: ') + (v.okSig ? api.t('✓ صالح', '✓ valid') : api.t('✗ مرفوض', '✗ rejected')), x, y, v.okSig ? '#5bd97a' : '#ef6472', { size: 10 }); y += 22;
      var all = v.okBody && v.okSig;
      CU.label(ctx, all ? api.t('✓ الرسالة سليمة كما أرسلها صاحب النطاق', '✓ the message is exactly as the domain sent it')
        : api.t('✗ الرسالة اتغيّرت في الطريق — ترفض أو تتحط في العزل', '✗ the message changed in transit — reject it or quarantine it'), x, y, all ? '#5bd97a' : '#ef6472', { size: 11 });
      mBody.set((sigBh || '').slice(0, 10) + '…');
      mV.set(all ? api.t('صالح', 'valid') : api.t('مرفوض', 'rejected'));
    }

    api.setTakeaway(api.t(
      'التوقيع بيسافر مع الرسالة ويتحقق بمفتاح منشور، من غير أي اتفاق مسبق. ده أرخص من كل أنظمة المصادقة اللي بتعتمد على المسار.',
      'The signature travels with the message and checks against a published key, with no prior agreement. That is cheaper than every path-based authentication scheme.'));
    sign();
    api.anim(function () { draw(); });
  }
});
