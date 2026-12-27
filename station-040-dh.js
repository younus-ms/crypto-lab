LAB.define({
  id: 'dh', num: 40, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="9" r="2.5"/><circle cx="18" cy="9" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 10.5l2.6 5M16 10.5l-2.6 5"/></svg>',
  title: { ar: 'تبادل المفاتيح: خلط ألوان بالأرقام', en: 'Key exchange: mixing colours with numbers' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'كل طرف بيخلط سرّه بالعلن ويبعت الخليط. الطرف التاني بيضيف سرّه فيوصل لنفس اللون — واللي في النص عنده خليطين مش لونين.', en: 'Each side mixes its secret with the public value and sends the mix. The other side adds its own secret and lands on the same colour, while anyone in between holds two mixes, not the colours.' },
  fact: {
    ar: 'فكرة Diffie–Hellman زي خلط الألوان: عندنا لون عام (g) وقاعدة (المجموعة p). أليس بتختار سرّ a وتحسب g^a mod p وتبعته. بوب بيختار b ويحسب g^b. أليس بتاخد g^b وترفعه لـa فتحصل على g^(ab)، وبوب نفس الحاجة. نفس السرّ، ومحدش شافه على السلك. اللي في النص عنده g^a وg^b بس، ومش قادر يطلّع g^(ab) — دي مسألة اللوغاريتم المتقطّع. الأمان بيعتمد على حجم المجموعة: مجموعة 2048 بت آمنة، ومجموعة صغيرة بتتكسر بالعدّ زي اللي في النص التاني من المحطة.',
    en: 'Diffie–Hellman works like mixing paint: there is a public colour (g) and a rule (the group p). Alice picks a secret a, computes g^a mod p and sends it. Bob picks b and computes g^b. Alice raises g^b to a and gets g^(ab); Bob does the same. One shared secret that never crossed the wire. Anyone in the middle holds only g^a and g^b and cannot produce g^(ab): that is the discrete logarithm problem. Security depends on the group size. A 2048-bit group is sound; a small group falls to counting, as the second half of this station shows.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شوف السرّين متطابقين في المجموعة الكبيرة. بعدين كبّر خانة السرّ في المجموعة الصغيرة وشوف زمن الكسر بيطير.',
    en: '<b>Try this:</b> see the two secrets match in the large group. Then raise the secret size in the small group and watch the break time fly.'
  },
  schematic: false,
  source: { label: 'RFC 3526 §3 (MODP group 14); NIST SP 800-56A Rev.3', url: 'https://www.rfc-editor.org/rfc/rfc3526' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var bits = 16;
    var alice = CR.dhKeypair(), bob = CR.dhKeypair();
    var sA = CR.dhShared(bob.pub, alice.priv), sB = CR.dhShared(alice.pub, bob.priv);

    var mBig = api.metric({ label: { ar: 'السرّين متطابقين؟', en: 'Secrets match?' } });
    var mSmall = api.metric({ label: { ar: 'سرّ المجموعة الصغيرة', en: 'Small-group secret' } });
    var mTime = api.metric({ label: { ar: 'زمن الكسر', en: 'Break time' } });

    // مجموعة صغيرة عشان العدّ يبان: p = 2^31 − 1 (أوليّ)، g = 2
    var P = 2147483647n, G = 2n;
    function hx(n) { return n.toString(16).slice(0, 18) + '…'; }

    api.ui.slider(api.panel, {
      label: { ar: 'طول سرّ المجموعة الصغيرة (بت)', en: 'Small-group secret size (bits)' }, min: 8, max: 24, step: 1, value: bits,
      oninput: function (v) { bits = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الدرس:</b> التبادل سليم رياضيًا في المجموعتين — الفرق إن المجموعة الصغيرة بتخلي العدّ ممكن. في العالم الحقيقي المجموعة 2048 بت أو أكبر (أو منحنى زي X25519).',
      '<b>The lesson:</b> the exchange is mathematically sound in both groups. The difference is that a small group makes counting possible. In the real world the group is 2048 bits or more, or a curve such as X25519.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34;
      CU.label(ctx, api.t('١) التبادل الحقيقي — مجموعة MODP 2048 بت', '1) the real exchange — a 2048-bit MODP group'), x0, y, '#37d6c2', { size: 11 });
      y += 22;
      CU.label(ctx, '\u202A' + 'g^a = ' + hx(alice.pub) + '\u202C', x0, y, '#93a6c0', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'g^b = ' + hx(bob.pub) + '\u202C', x0, y + 20, '#93a6c0', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'A: g^(ab) = ' + hx(sA) + '\u202C', x0, y + 44, '#5bd97a', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'B: g^(ab) = ' + hx(sB) + '\u202C', x0, y + 64, '#5bd97a', { size: 10.5, mono: true });

      y += 96;
      CU.label(ctx, api.t('٢) مجموعة صغيرة — إيف بتعدّ لحد ما تلاقي السرّ', '2) a small group — Eve counts until she finds the secret'), x0, y, '#f7b23f', { size: 11 });
      y += 22;
      var max = Math.pow(2, bits);
      var a = 1 + Math.floor(Math.random() * (max - 1));
      var pubA = CR.modPow(G, BigInt(a), P);
      var t0 = performance.now();
      var found = 0, val = 1n, i = 0;
      for (i = 1; i <= max; i++) {
        val = (val * G) % P;
        if (val === pubA) { found = i; break; }
      }
      var ms = performance.now() - t0;
      var shared = CR.modPow(pubA, BigInt(a), P);

      CU.label(ctx, '\u202A' + 'g^a mod p = ' + pubA.toString() + '\u202C', x0, y, '#93a6c0', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'Eve found a = ' + found + '  (' + i + ' steps)\u202C', x0, y + 20, '#ef6472', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'g^(ab) = ' + shared.toString() + '\u202C', x0, y + 40, '#ef6472', { size: 10.5, mono: true });

      CU.bar(ctx, x0, y + 56, Math.min(420, w - 60), 12, i / max, '#f7b23f');
      CU.label(ctx, api.t('الفضاء: ' + max.toLocaleString('en-US') + ' احتمال', 'space: ' + max.toLocaleString('en-US') + ' candidates'), x0, y + 84, '#6b7f99', { size: 9.5 });

      mBig.set(sA === sB ? api.t('متطابق', 'matched') : api.t('مختلف', 'split'));
      mBig.tone(sA === sB ? '#5bd97a' : '#ef6472');
      mSmall.set('a = ' + found);
      mTime.set(ms < 1000 ? ms.toFixed(0) + ' ms' : (ms / 1000).toFixed(2) + ' s');
      mTime.tone(ms > 1000 ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التبادل بيصنع سرًّا مشتركًا من غير ما يعدّي على السلك. الأمان في حجم المجموعة — مجموعة صغيرة بتتحوّل لمسألة عدّ.',
      '<b>Takeaway:</b> the exchange builds a shared secret that never crosses the wire. Its security lives in the group size: shrink the group and the problem becomes counting.'));
    api.anim(function () { draw(); });
    draw();
  }
});
