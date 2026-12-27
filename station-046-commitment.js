LAB.define({
  id: 'commitment', num: 46, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>',
  title: { ar: 'التعهّد: تخبّي قرار وتكشفه بعدين', en: 'Commitments: hide a choice, reveal it later' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'هاش (القرار ‖ عشوائي) = تعهّد. بيخبّي القرار، وبيمنعك تغيّره بعدين.', en: 'Hash of (choice ‖ randomness) is a commitment: it hides the choice and stops you changing it later.' },
  fact: {
    ar: 'التعهّد لازم يحقق حاجتين: الإخفاء (محدش يعرف قرارك من التعهّد) والإلزام (ما تقدرش تغيّره بعدين). البنية: c = H(m ‖ r) حيث r عشوائي. من غير r، أي حد يقدر يجرّب كل القرارات المحتملة ويقارن الهاش. لما تكشف، بتبعت m وr والمتحقق بيعيد حساب c. لو غيّرت حرف واحد، الهاش مختلف تمامًا. البروتوكول ده أساس المزادات المغلقة، وأوراق الاقتراع، وإثباتات المعرفة الصفرية (الالتزام r = g^k في المحطة 45 هو نفس الفكرة).',
    en: 'A commitment needs two properties: hiding (nobody learns your choice from the commitment) and binding (you cannot change it later). The construction is c = H(m ‖ r) with a random r. Without r, anyone can hash every possible choice and compare. To open, you send m and r, and the verifier recomputes c. Change one character and the hash is completely different. This is the base of sealed-bid auctions, voting protocols, and zero-knowledge proofs; the commitment r = g^k in station 45 is the same idea.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> تعهّد بقرار، بعدين حاول تكشف بقرار مختلف — الكشف بيفشل. ده الالتزام. وغيّر عشوائي واحد وشوف التعهّد بيتغيّر كله.',
    en: '<b>Try this:</b> commit to a choice, then try to open with a different one: the opening fails. That is binding. Change one random byte and watch the commitment change completely.'
  },
  schematic: false,
  source: { label: 'Pedersen (1991); Blum (1981) on coin flipping over the phone', url: 'https://link.springer.com/chapter/10.1007/3-540-46766-1_9' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var msg = 'أوافق على 500';
    var nonce = CR.rand(16);
    var committed = null;
    var openWith = null;

    var mCommit = api.metric({ label: { ar: 'التعهّد', en: 'Commitment' } });
    var mCheck = api.metric({ label: { ar: 'الكشف', en: 'Opening' } });
    var mTamper = api.metric({ label: { ar: 'محاولة تغيير', en: 'Tamper attempt' } });

    function commit() { committed = CR.sha256(CR.utf8(msg).concat(nonce)); openWith = null; draw(); }
    api.ui.text(api.panel, { label: { ar: 'القرار', en: 'Choice' }, value: msg, maxLength: 32, oninput: function (v) { msg = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'تعهّد الآن', en: 'Commit now' }, onclick: commit });
    api.ui.button(api.panel, { label: { ar: 'اكشف (بالقرار الحالي)', en: 'Open (with the current choice)' }, onclick: function () { openWith = msg; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'حاول تغيير القرار بعد التعهّد', en: 'Try to change it after committing' }, onclick: function () { openWith = msg + '!'; draw(); } });
    CU.note(api.panel, api.t(
      '<b>فايدة عملية:</b> في مزاد مغلق، كل واحد يبعت تعهّد بعرضه قبل الموعد. محدش يشوف العروض، ومحدش يقدر يغيّر عرضه بعد ما شاف الباقي.',
      '<b>In practice:</b> in a sealed-bid auction everyone commits a bid before the deadline. Nobody sees the bids, and nobody can change theirs after seeing the others.'));

    function draw() {
      if (!committed) committed = CR.sha256(CR.utf8(msg).concat(nonce));
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34;
      CU.label(ctx, api.t('العشوائي r (16 بايت)', 'randomness r (16 bytes)'), x0, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x0, y + 10, nonce, { cw: 26, ch: 18, cols: 16, size: 9, color: '#6b7f99' });

      y += 44;
      CU.label(ctx, api.t('التعهّد c = H(m ‖ r)', 'commitment c = H(m ‖ r)'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + CR.hex(committed) + '\u202C', x0, y + 20, '#37d6c2', { size: 11, mono: true });

      y += 52;
      var shown = openWith == null ? msg : openWith;
      var recomputed = CR.sha256(CR.utf8(shown).concat(nonce));
      var ok = CR.hex(recomputed) === CR.hex(committed);
      CU.label(ctx, api.t('القرار المكشوف', 'the opened choice'), x0, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + shown + '\u202C', x0, y + 20, '#eaf1fa', { size: 12, mono: true });
      CU.label(ctx, api.t('إعادة الحساب', 'recomputed'), x0, y + 44, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + CR.hex(recomputed).slice(0, 32) + '…\u202C', x0, y + 62, ok ? '#5bd97a' : '#ef6472', { size: 10.5, mono: true });

      CU.box(ctx, x0, y + 78, Math.min(400, w - 60), 28, (ok ? '#5bd97a' : '#ef6472') + '18', (ok ? '#5bd97a' : '#ef6472') + '55', 7);
      CU.label(ctx, ok ? api.t('الكشف مطابق للتعهّد ✓', 'the opening matches the commitment ✓') : api.t('الكشف مش مطابق ✗', 'the opening does not match ✗'), x0 + 14, y + 97, ok ? '#5bd97a' : '#ef6472', { size: 10.5 });

      mCommit.set('\u202A' + CR.hex(committed).slice(0, 10) + '…\u202C');
      mCheck.set(ok ? api.t('مطابق', 'matches') : api.t('مرفوض', 'rejected'));
      mCheck.tone(ok ? '#5bd97a' : '#ef6472');
      var tampered = openWith != null && openWith !== msg;
      mTamper.set(tampered ? (ok ? api.t('نجح!', 'worked!') : api.t('فشل', 'failed')) : api.t('—', '—'));
      mTamper.tone(tampered && !ok ? '#5bd97a' : '#6b7f99');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الهاش بيمنحك «ختم» على قرار بدون كشفه. العشوائي r هو اللي بيمنع التخمين، والهاش هو اللي بيمنع التغيير.',
      '<b>Takeaway:</b> a hash gives you a seal on a choice without revealing it. The random r blocks guessing, and the hash blocks changing your mind.'));
    api.anim(function () { draw(); });
    commit();
  }
});
