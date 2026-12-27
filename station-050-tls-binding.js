LAB.define({
  id: 'tls-binding', num: 50, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M7 12a5 5 0 0110 0v5a2 2 0 01-2 2H9a2 2 0 01-2-2z"/><path d="M12 4v3"/></svg>',
  title: { ar: 'ربط المحادثة والسرّية الأمامية', en: 'Binding the conversation and forward secrecy' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'التوقيع على الهاش بيقفل المحادثة كلها، والمفاتيح المؤقتة بتخلي مفتاح السيرفر الطويل ما يفكّش جلسات قديمة.', en: 'Signing the transcript locks the whole conversation, and ephemeral keys mean the server’s long-term key cannot open old sessions.' },
  fact: {
    ar: 'حاجتان بيفرّقوا TLS 1.3 عن أي «تشفير مركّب»: (١) الربط — كل رسالة داخلة في transcript hash، والـFinished = HMAC على الهاش ده. أي تعديل في أي رسالة، حتى في قائمة الخوارزميات، بيغيّر الهاش فيفشل الـFinished عند الطرف التاني. (٢) السرّية الأمامية — المفاتيح كلها مشتقة من مفاتيح مؤقتة بتُحذف بعد المصافحة. لو مفتاح السيرفر الخاص اتسرق بعد سنة، ما يقدرش يفك جلسة اتسجلت قبل كده، لأن سرّها كان في المفاتيح المؤقتة اللي اتمسحت. في TLS القديم بمفتاح RSA ثابت، تسريب المفتاح كان بيفتح كل التسجيلات القديمة.',
    en: 'Two things separate TLS 1.3 from “encryption bolted on”. First, binding: every message enters a transcript hash, and Finished is an HMAC over that hash. A change to any message, even to the list of algorithms, changes the hash and the other side’s Finished check fails. Second, forward secrecy: every key is derived from ephemeral keys that are deleted after the handshake. If the server’s private key is stolen a year later, it cannot open a session recorded earlier, because that session’s secret lived in ephemeral keys that no longer exist. With old TLS and a static RSA key, leaking the key opened every past recording.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> عدّل ClientHello وشوف الـFinished بيفشل عند العميل. بعدين «احذف» المفاتيح المؤقتة وشوف إعادة حساب مفتاح الجلسة بتبقى مستحيلة.',
    en: '<b>Try this:</b> tamper with the ClientHello and watch the client reject the server’s Finished. Then “delete” the ephemeral keys and see that recomputing the session key becomes impossible.'
  },
  schematic: false,
  source: { label: 'RFC 8446 §4.4.4 (Finished), §1.2 (forward secrecy)', url: 'https://www.rfc-editor.org/rfc/rfc8446' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var client = CR.ecKeypair(), server = CR.ecKeypair();
    var tampered = false, ephDeleted = false;

    var mFin = api.metric({ label: { ar: 'فحص Finished', en: 'Finished check' } });
    var mKey = api.metric({ label: { ar: 'مفتاح الجلسة', en: 'Session key' } });
    var mRe = api.metric({ label: { ar: 'إعادة الحساب', en: 'Recompute' } });

    function expandLabel(secret, label, context, len) {
      var full = 'tls13 ' + label;
      var info = [len >> 8, len & 255, full.length].concat(CR.utf8(full), [context.length]).concat(context);
      return CR.hkdfExpand(secret, info, len);
    }
    // نص المصافحة كما يراه كل طرف — التعديل بيحصل في ClientHello
    function clientHello() { return 'ClientHello|cipher=AES128-GCM|key_share=' + client.Q.x.toString(16); }
    function clientHelloSeen() { return tampered ? clientHello() + '|extra=injected' : clientHello(); }
    function serverHello() { return 'ServerHello|cipher=AES128-GCM|key_share=' + server.Q.x.toString(16); }

    api.ui.toggle(api.panel, {
      label: { ar: 'المهاجم عدّل ClientHello', en: 'Attacker edits ClientHello' }, value: false,
      onLabel: { ar: 'معدّل', en: 'Tampered' }, offLabel: { ar: 'سليم', en: 'Clean' },
      onchange: function (v) { tampered = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'المفاتيح المؤقتة', en: 'Ephemeral keys' }, value: false,
      onLabel: { ar: 'محذوفة', en: 'Deleted' }, offLabel: { ar: 'موجودة', en: 'Present' },
      onchange: function (v) { ephDeleted = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الربط هو اللي بيمنع الرجل في المنتصف:</b> لو حد غيّر رسالة في المصافحة، الـtranscript بيتغيّر، والتوقيع والـFinished بيفشلوا. المصادقة بتحمي المحادثة نفسها، مش بس المفتاح.',
      '<b>Binding is what stops the man in the middle:</b> change any handshake message and the transcript changes, so both the signature and Finished fail. Authentication protects the conversation itself, not just the key.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var thClient = CR.sha256(CR.utf8(clientHello() + serverHello()));
      var thServer = CR.sha256(CR.utf8(clientHelloSeen() + serverHello()));
      var shared = CR.ecdh(client.d, server.Q);
      var early = CR.hkdfExtract(CR.zeros(32), [0]);
      var hsSecret = CR.hkdfExtract(expandLabel(early, 'derived', CR.sha256([]), 32), CR.bigToBytes(shared, 32));
      var cHs = expandLabel(hsSecret, 'c hs traffic', thServer, 32);
      var finKey = expandLabel(cHs, 'finished', CR.sha256([]), 32);
      var serverFin = CR.hmac(finKey, thServer);
      var clientExpects = CR.hmac(expandLabel(expandLabel(hsSecret, 'c hs traffic', thClient, 32), 'finished', CR.sha256([]), 32), thClient);
      var finOK = CR.hex(serverFin) === CR.hex(clientExpects);
      var sessionKey = expandLabel(CR.hkdfExtract(expandLabel(hsSecret, 'derived', CR.sha256([]), 32), CR.zeros(32)), 'c ap traffic', thClient, 32);

      var x0 = 26, y = 34;
      function line(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 170, y, color, { size: 10, mono: true });
        y += 22;
      }
      line(api.t('transcript عند العميل', 'transcript at the client'), CR.hex(thClient).slice(0, 28) + '…', '#37d6c2');
      line(api.t('transcript عند السيرفر', 'transcript at the server'), CR.hex(thServer).slice(0, 28) + '…', tampered ? '#ef6472' : '#37d6c2');
      y += 6;
      line('Finished (سيرفر)', CR.hex(serverFin).slice(0, 28) + '…', '#9a8cf8');
      line(api.t('اللي العميل متوقعه', 'what the client expects'), CR.hex(clientExpects).slice(0, 28) + '…', finOK ? '#5bd97a' : '#ef6472');

      CU.box(ctx, x0, y + 4, Math.min(430, w - 60), 28, (finOK ? '#5bd97a' : '#ef6472') + '18', (finOK ? '#5bd97a' : '#ef6472') + '55', 7);
      CU.label(ctx, finOK ? api.t('المحادثة مربوطة: مفيش تعديل', 'the conversation is bound: no edits') : api.t('تعديل اتكشف: العميل بيرفض المصافحة', 'an edit was caught: the client rejects the handshake'), x0 + 14, y + 23, finOK ? '#5bd97a' : '#ef6472', { size: 10.5 });

      y += 48;
      CU.label(ctx, api.t('من إيه بيتكوّن مفتاح الجلسة؟', 'what the session key is made of'), x0, y, '#93a6c0', { size: 10 });
      y += 20;
      CU.label(ctx, api.t('مفتاح العميل المؤقت + مفتاح السيرفر المؤقت → سرّ مشترك → HKDF', 'client ephemeral key + server ephemeral key → shared secret → HKDF'), x0, y, ephDeleted ? '#3d4d66' : '#5bd97a', { size: 10 });
      y += 20;
      CU.label(ctx, api.t('مفتاح الشهادة (طويل المدى): بيوقّع على المحادثة فقط — مش داخل في اشتقاق المفتاح', 'the certificate key (long-term): signs the conversation only, not an input to the key'), x0, y, '#93a6c0', { size: 10 });
      y += 26;
      CU.label(ctx, api.t('مفتاح الجلسة', 'session key'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + (ephDeleted ? api.t('غير قابل لإعادة الحساب — المفاتيح المؤقتة اتمسحت', 'not recomputable: the ephemeral keys are gone') : CR.hex(sessionKey).slice(0, 32) + '…') + '\u202C',
        x0 + 170, y, ephDeleted ? '#ef6472' : '#5bd97a', { size: 10, mono: true });

      mFin.set(finOK ? api.t('سليم', 'valid') : api.t('فشل', 'failed'));
      mFin.tone(finOK ? '#5bd97a' : '#ef6472');
      mKey.set(ephDeleted ? api.t('مجهول', 'unknown') : '\u202A' + CR.hex(sessionKey).slice(0, 10) + '…\u202C');
      mRe.set(ephDeleted ? api.t('مستحيل', 'impossible') : api.t('ممكن', 'possible'));
      mRe.tone(ephDeleted ? '#5bd97a' : '#6b7f99');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المصادقة بتحمي المحادثة كلها (transcript)، والسرّية الأمامية بتحمي الماضي (مفاتيح مؤقتة). الاتنين مع بعض هما اللي بيخلوا الاتصال آمن فعلًا.',
      '<b>Takeaway:</b> authentication protects the whole conversation (the transcript) and forward secrecy protects the past (ephemeral keys). Together they are what makes a connection actually safe.'));
    api.anim(function () { draw(); });
    draw();
  }
});
