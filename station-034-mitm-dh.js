LAB.define({
  id: 'mitm-dh', num: 34, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 17h5l4-10 4 10h5"/><circle cx="12" cy="6" r="1.6"/></svg>',
  title: { ar: 'رجل في المنتصف: DH بدون مصادقة', en: 'Man in the middle: DH without authentication' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'تبادل Diffie–Hellman لوحده بيعمل سرّ مشترك مع أي حد — حتى مع اللي بيقف في النص.', en: 'Diffie–Hellman alone agrees a secret with anyone, including whoever stands in the middle.' },
  fact: {
    ar: 'Diffie–Hellman بيبني سرًّا مشتركًا بين طرفين، لكنه ما بيقولش مين الطرف التاني. لو مفيش مصادقة (توقيع أو شهادة أو مفتاح مثبّت مسبقًا)، «مولوري» بتقف في النص: بتتفق مع أليس على سرّ، ومع بوب على سرّ تاني. النتيجة إن أليس وبوب مش متفقين على نفس السرّ أصلًا، وكل واحد فيهم شايف تبادل سليم. بصمة السرّ (safety number) هي اللي بتفضح الحالة دي: بتبقى مختلفة عند الطرفين. الحل: مصادقة المفاتيح — TLS 1.3 بيوقّع على مفتاح DH بمفتاح الشهادة، وSignal بيستخدم مفاتيح هوية موثّقة.',
    en: 'Diffie–Hellman builds a shared secret between two parties but says nothing about who the other party is. Without authentication (a signature, a certificate, or a pre-pinned key), Mallory sits in the middle: she agrees one secret with Alice and another with Bob. The result is that Alice and Bob never share a secret at all, and each of them sees a healthy exchange. The secret fingerprint (a safety number) is what exposes the situation: it differs between the two ends. The fix is authenticating the keys: TLS 1.3 signs the DH key with the certificate key, and Signal uses verified identity keys.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «الاعتراض» وشوف البصمتين بيختلفوا. اقفله وشوفهم بيطابقوا. لاحظ إن مفيش رسالة خطأ في الحالتين.',
    en: '<b>Try this:</b> switch interception on and watch the two fingerprints diverge. Switch it off and watch them match. Notice that neither case produces an error anywhere.'
  },
  schematic: false,
  source: { label: 'RFC 7748 §7 (security considerations); NIST SP 800-56A Rev.3 §5.6.2.2', url: 'https://www.rfc-editor.org/rfc/rfc7748' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var alice = CR.dhKeypair(), bob = CR.dhKeypair(), m1 = CR.dhKeypair(), m2 = CR.dhKeypair();
    var intercept = true;

    // بصمة قصيرة للسرّ: أول 8 بايت من SHA-256 للنص العشري — للمقارنة بالعين
    function fp(s) { return CR.hex(CR.sha256(CR.utf8(s.toString()))).slice(0, 8); }
    function head(n) { return n.toString(16).slice(0, 12) + '…'; }

    var mAlice = api.metric({ label: { ar: 'بصمة سرّ أليس', en: 'Alice’s secret' } });
    var mBob = api.metric({ label: { ar: 'بصمة سرّ بوب', en: 'Bob’s secret' } });
    var mVerdict = api.metric({ label: { ar: 'الطرفان', en: 'The two ends' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'الاعتراض', en: 'Interception' }, value: true,
      onLabel: { ar: 'مولوري في النص', en: 'Mallory in the middle' },
      offLabel: { ar: 'اتصال مباشر', en: 'Direct connection' },
      onchange: function (v) { intercept = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الإصلاح:</b> وقّع على مفتاح DH بمفتاح موثّق (شهادة في TLS، مفتاح هوية في Signal). ولما التطبيق يعرض بصمة أمان، قارنها بصوت — المقارنة دي هي المصادقة الحقيقية.',
      '<b>The fix:</b> sign the DH key with a trusted key (a certificate in TLS, an identity key in Signal). And when an app shows a safety number, compare it out loud: that comparison is the real authentication.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var aS = intercept ? CR.dhShared(m1.pub, alice.priv) : CR.dhShared(bob.pub, alice.priv);
      var bS = intercept ? CR.dhShared(m2.pub, bob.priv) : CR.dhShared(alice.pub, bob.priv);
      var mAliceS = CR.dhShared(alice.pub, m1.priv);
      var mBobS = CR.dhShared(bob.pub, m2.priv);

      var bw = Math.min(156, w / 4.2), bh = 58, y = 40;
      var ax = 26, mx = w / 2 - bw / 2, bx = w - 26 - bw;
      function node(x, title, sub, color) {
        CU.box(ctx, x, y, bw, bh, color + '18', color + '66', 8);
        CU.label(ctx, title, x + bw / 2, y + 22, color, { size: 12, align: 'center', weight: '700' });
        CU.label(ctx, sub, x + bw / 2, y + 40, '#93a6c0', { size: 9, align: 'center', mono: true });
      }
      node(ax, api.t('أليس', 'Alice'), 'a: ' + head(alice.priv), '#37d6c2');
      node(bx, api.t('بوب', 'Bob'), 'b: ' + head(bob.priv), '#4aa8e0');
      if (intercept) node(mx, api.t('مولوري', 'Mallory'), api.t('مفتاحان', 'two keys'), '#ef6472');

      var ay = y + bh + 24;
      CU.arrow(ctx, ax + bw, ay, intercept ? mx : bx, ay, '#6b7f99', false);
      CU.arrow(ctx, bx, ay + 20, intercept ? mx + bw : ax + bw, ay + 20, '#6b7f99', false);
      CU.label(ctx, api.t('مفتاح أليس العام', 'Alice’s public key'), ax + bw + 6, ay - 7, '#6b7f99', { size: 9.5 });
      CU.label(ctx, api.t('مفتاح بوب العام', 'Bob’s public key'), bx - 92, ay + 34, '#6b7f99', { size: 9.5 });

      var fy = ay + 58;
      CU.label(ctx, api.t('بصمة السرّ عند أليس', 'Alice’s secret fingerprint'), ax, fy, '#93a6c0', { size: 10 });
      CU.label(ctx, fp(aS), ax, fy + 18, '#37d6c2', { size: 14, mono: true });
      CU.label(ctx, api.t('بصمة السرّ عند بوب', 'Bob’s secret fingerprint'), bx, fy, '#93a6c0', { size: 10 });
      CU.label(ctx, fp(bS), bx, fy + 18, '#4aa8e0', { size: 14, mono: true });
      if (intercept) {
        CU.label(ctx, api.t('سرّ مولوري مع أليس', 'Mallory ↔ Alice'), mx - 24, fy, '#93a6c0', { size: 10 });
        CU.label(ctx, fp(mAliceS), mx - 24, fy + 18, '#ef6472', { size: 13, mono: true });
        CU.label(ctx, api.t('سرّ مولوري مع بوب', 'Mallory ↔ Bob'), mx - 24, fy + 42, '#93a6c0', { size: 10 });
        CU.label(ctx, fp(mBobS), mx - 24, fy + 60, '#ef6472', { size: 13, mono: true });
      }

      var same = fp(aS) === fp(bS);
      var vy = fy + 96;
      CU.box(ctx, ax, vy, w - 52, 30, (same ? '#5bd97a' : '#ef6472') + '18', (same ? '#5bd97a' : '#ef6472') + '55', 7);
      CU.label(ctx, same
        ? api.t('الطرفان بيتكلموا مع بعض بنفس السرّ — الاتصال سليم', 'both ends share one secret: the connection is sound')
        : api.t('الطرفان مش متفقين على نفس السرّ — في طرف تالت بيكلم الاتنين', 'the two ends hold different secrets: a third party talks to both'),
        ax + 14, vy + 20, same ? '#5bd97a' : '#ef6472', { size: 11 });

      mAlice.set(fp(aS)); mBob.set(fp(bS));
      mBob.tone(same ? '#5bd97a' : '#ef6472');
      mVerdict.set(same ? api.t('متطابق', 'matched') : api.t('مختلف', 'split'));
      mVerdict.tone(same ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التبادل لوحده بينتج سرّ، مش هوية. المصادقة (توقيع على مفتاح DH) هي اللي بتحوّل «سرّ مع حد» لـ«سرّ مع الشخص الصح».',
      '<b>Takeaway:</b> an exchange produces a secret, not an identity. Authentication, a signature over the DH key, is what turns “a secret with someone” into “a secret with the right someone”.'));
    api.anim(function () { draw(); });
    draw();
  }
});
