LAB.define({
  id: 'aead-aad', num: 67, category: 'defenses',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3l7 4v6c0 4-3 7-7 8-4-1-7-4-7-8V7z"/><path d="M9 12l2 2 4-4"/></svg>',
  title: { ar: 'البيانات المرتبطة: الوسم بيلزم الرسالة بسياقها', en: 'Associated data: the tag binds a message to its context' },
  subtitle: { ar: 'الدفاعات', en: 'Defenses' },
  card: { ar: 'في AEAD الوسم بيغطي الرأس كذلك: لو حد غيّر المستخدم أو الترتيب، الفك بيفشل.', en: 'In an AEAD the tag also covers the header: change the user or the sequence number and decryption fails.' },
  fact: {
    ar: 'AES-GCM (وكل AEAD) بياخد بيانات مرتبطة (AAD) بتدخل حساب الوسم من غير ما تتشفّر. النتيجة: الوسم بيثبت إن النص المشفّر ده بيخص الرأس ده بالظبط. من غير AAD، المهاجم يقدر ينقل نصًا مشفّرًا من سياق لسياق (رسالة من مستخدم لمستخدم تاني، أو إعادة ترتيب حزم) والوسم هيفضل سليم. SP 800-38D §5.2 بيعرّف AAD كجزء من المدخل، وTLS 1.3 بيحط رأس السجل كله في AAD.',
    en: 'AES-GCM (and every AEAD) takes associated data (AAD) that enters the tag computation without being encrypted. The tag therefore proves that this ciphertext belongs to exactly this header. Without AAD an attacker can move a ciphertext to another context (a message from one user to another, or reorder packets) and the tag stays valid. SP 800-38D §5.2 defines AAD as part of the input, and TLS 1.3 puts the whole record header into it.'
  },
  tryThis: { ar: '<b>جرّب:</b> غيّر المستخدم في الرأس — الوسم بيفشل. رجّعه — بيفتح.', en: '<b>Try this:</b> change the user in the header and the tag fails. Put it back and it opens.' },
  schematic: false,
  source: { label: 'NIST SP 800-38D §5.2 و§7.1; RFC 8446 §5.2 (record header in AAD)', url: 'https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var key = CR.utf8('0123456789abcdef'), nonce = CR.zeros(12);
    var plain = 'transfer 250 to savings';
    var user = 'alice', seq = 1;

    var mTag = api.metric({ label: { ar: 'الوسم', en: 'Tag' } });
    var mVerdict = api.metric({ label: { ar: 'الفك', en: 'Decrypt' } });
    var mAad = api.metric({ label: { ar: 'AAD', en: 'AAD' } });

    function header() { return 'user=' + user + ';seq=' + seq; }

    api.ui.segmented(api.panel, {
      label: { ar: 'المستخدم في الرأس', en: 'User in the header' }, value: 'alice',
      options: [{ value: 'alice', label: { ar: 'alice', en: 'alice' } }, { value: 'mallory', label: { ar: 'mallory', en: 'mallory' } }],
      onchange: function (v) { user = v; draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'أعد الترتيب (seq+1)', en: 'Reorder (seq+1)' }, onclick: function () { seq = seq === 1 ? 2 : 1; draw(); } });
    CU.note(api.panel, api.t(
      '<b>الوسم محسوب على AAD الأصلي</b> (user=alice;seq=1). غيّر الرأس وشوف الفك بيفشل — نفس النص المشفّر بالظبط.',
      '<b>The tag was computed over the original AAD</b> (user=alice;seq=1). Change the header and decryption fails, with the ciphertext untouched.'));

    var sealed = CR.gcmEncrypt(CR.utf8(plain), key, nonce, CR.utf8('user=alice;seq=1'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var opened = CR.gcmDecrypt(sealed.ct, key, nonce, sealed.tag, CR.utf8(header()));
      var x = 26, y = 34;

      CU.label(ctx, api.t('الرأس الحالي: ' + header(), 'current header: ' + header()), x, y, '#93a6c0', { size: 10 });
      y += 20;
      CU.label(ctx, api.t('الرأس اللي الوسم اتحسب عليه: user=alice;seq=1', 'header the tag was computed over: user=alice;seq=1'), x, y, '#6b7f99', { size: 9.5 });
      y += 24;
      CU.label(ctx, api.t('النص المشفّر (متغيّرش)', 'ciphertext (unchanged)'), x, y, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 150, y - 10, sealed.ct.slice(0, 10), { cw: 24, ch: 16, cols: 10, size: 8.5, color: '#37d6c2' });
      y += 24;
      CU.label(ctx, api.t('الوسم', 'tag'), x, y, '#93a6c0', { size: 9.5 });
      CU.hexGrid(ctx, x + 150, y - 10, sealed.tag.slice(0, 10), { cw: 24, ch: 16, cols: 10, size: 8.5, color: '#a78bfa' });

      y += 40;
      var ok = opened !== null;
      var col = ok ? '#5bd97a' : '#ef6472';
      CU.box(ctx, x, y, Math.min(430, w - 60), 32, col + '18', col + '55', 7);
      CU.label(ctx, ok ? api.t('✓ اتفتح: ' + CR.fromUtf8(opened), '✓ opened: ' + CR.fromUtf8(opened))
        : api.t('✗ الوسم فشل — الرأس مش بتاع النص ده', '✗ tag failed: the header does not belong to this ciphertext'), x + 14, y + 21, col, { size: 10 });

      y += 48;
      CU.label(ctx, api.t('AAD هو اللي بيربط الاتنين. من غيره، النص المشفّر بيتنقل بين السياقات والوسم بيفضل سليم.',
        'AAD is what binds the two. Without it a ciphertext moves between contexts and the tag stays valid.'), x, y, '#6b7f99', { size: 9.5 });

      mTag.set('\u202A' + CR.hex(sealed.tag).slice(0, 8) + '…\u202C');
      mTag.tone('#a78bfa');
      mVerdict.set(ok ? api.t('نجح', 'ok') : api.t('فشل', 'failed'));
      mVerdict.tone(col);
      mAad.set(header());
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> لو الرسالة ليها سياق (مستخدم، ترتيب، بروتوكول)، السياق ده لازم يدخل الوسم كـAAD — وإلا الوسم بيثبت المحتوى بس.',
      '<b>Takeaway:</b> if a message has a context (user, sequence, protocol), that context must enter the tag as AAD; otherwise the tag only proves content.'));
    api.anim(function () { draw(); });
    draw();
  }
});
