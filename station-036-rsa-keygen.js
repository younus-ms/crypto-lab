LAB.define({
  id: 'rsa-keygen', num: 36, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="12" r="4"/><path d="M12 12h9M17 12v4M20 12v3"/></svg>',
  title: { ar: 'بناء مفتاح RSA من عددين أوليين', en: 'Building an RSA key from two primes' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'عددان أوليان → n وφ → مفتاح عام (e, n) ومفتاح خاص (d, n). كل الأرقام هنا محسوبة قدامك.', en: 'Two primes give n and φ, then a public key (e, n) and a private key (d, n). Every number here is computed in front of you.' },
  fact: {
    ar: 'RSA بيبني على إن الضرب سهل والتحليل صعب: p×q في لمح البصر، لكن استخراج p من n مستحيل عمليًا لو n كبير. الخطوات: نختار عددين أوليين p وq، نحسب n = p·q، وφ = (p−1)(q−1)، ونختار e بحيث gcd(e, φ) = 1 (الشائع 65537)، ونحسب d = e⁻¹ mod φ. المفتاح العام (e, n) بيشفّر، والخاص (d, n) بيفك، لأن m^(e·d) ≡ m (mod n). الأمان كله في طول n: 2048 بت هي الحد الأدنى المقبول اليوم، و3072 أنسب لبيانات عمرها طويل.',
    en: 'RSA rests on multiplication being easy and factoring being hard: p×q is instant, while pulling p back out of n is impractical when n is large. The steps: pick two primes p and q, compute n = p·q and φ = (p−1)(q−1), choose e with gcd(e, φ) = 1 (65537 is the usual choice), and compute d = e⁻¹ mod φ. The public key (e, n) encrypts and the private key (d, n) decrypts, because m^(e·d) ≡ m (mod n). All the security lives in the size of n: 2048 bits is the current minimum, and 3072 suits data with a long life.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر حجم الأعداد الأولية وشوف n بيكبر. غيّر e لـ3 وشوف d بيتغيّر. اتأكد إن d·e mod φ = 1 دايمًا.',
    en: '<b>Try this:</b> change the prime size and watch n grow. Set e to 3 and watch d change. Check that d·e mod φ = 1 every time.'
  },
  schematic: false,
  source: { label: 'RSA (1978); NIST SP 800-57 Part 1 Rev.5 §5.6.1 (key sizes)', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var bits = 32, eSel = 65537n, K = null;

    var mBits = api.metric({ label: { ar: 'طول n', en: 'n size' } });
    var mPhi = api.metric({ label: { ar: 'd·e mod φ', en: 'd·e mod φ' } });
    var mTrip = api.metric({ label: { ar: 'رحلة الرسالة', en: 'Round trip' } });

    function keygen() { K = CR.rsaKeygen(bits, eSel); draw(); }
    api.ui.segmented(api.panel, {
      label: { ar: 'حجم كل عدد أولي', en: 'Prime size' }, value: 32,
      options: [{ value: 16, label: { ar: '16 بت', en: '16 bit' } }, { value: 24, label: { ar: '24 بت', en: '24 bit' } }, { value: 32, label: { ar: '32 بت', en: '32 bit' } }],
      onchange: function (v) { bits = v; keygen(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الأس العام e', en: 'Public exponent e' }, value: 65537,
      options: [{ value: 3, label: { ar: '3', en: '3' } }, { value: 17, label: { ar: '17', en: '17' } }, { value: 65537, label: { ar: '65537', en: '65537' } }],
      onchange: function (v) { eSel = BigInt(v); keygen(); }
    });
    api.ui.button(api.panel, { label: { ar: 'ولّد مفتاح جديد', en: 'Generate a new key' }, onclick: keygen });
    CU.note(api.panel, api.t(
      '<b>ملاحظة:</b> الأحجام هنا صغيرة (64–128 بت) عشان الأرقام تبان وتُحسب بسرعة. مفتاح حقيقي 2048 بت = عدد أوليان 1024 بت. المبدأ واحد، والفرق في الحجم بس.',
      '<b>Note:</b> the sizes here are small (64–128 bits) so the numbers stay readable and compute fast. A real 2048-bit key means two 1024-bit primes. Same principle, only the size differs.'));

    function draw() {
      if (!K) K = CR.rsaKeygen(bits, eSel);
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34, lh = 26;
      function row(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10.5 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 118, y, color || '#eaf1fa', { size: 11, mono: true });
        y += lh;
      }
      row('p', K.p.toString(), '#37d6c2');
      row('q', K.q.toString(), '#37d6c2');
      row('n = p·q', K.n.toString() + '  (' + K.n.toString(2).length + ' bit)', '#9a8cf8');
      row('φ = (p−1)(q−1)', K.phi.toString(), '#6b7f99');
      row('e', K.e.toString(), '#f7b23f');
      row('d = e⁻¹ mod φ', K.d.toString(), '#f7b23f');
      y += 6;
      ctx.strokeStyle = 'rgba(120,150,190,0.2)'; ctx.beginPath(); ctx.moveTo(x0, y - 8); ctx.lineTo(w - 30, y - 8); ctx.stroke();

      var m = 65n + BigInt(Math.floor(Math.random() * 1000)) % 100n;
      if (m >= K.n) m = K.n - 3n;
      var c = CR.rsaRaw(m, K.e, K.n);
      var back = CR.rsaRaw(c, K.d, K.n);
      row(api.t('الرسالة m', 'message m'), m.toString(), '#5bd97a');
      row('c = m^e mod n', c.toString(), '#4aa8e0');
      row('c^d mod n', back.toString() + (back === m ? '  ✓' : '  ✗'), back === m ? '#5bd97a' : '#ef6472');

      CU.label(ctx, api.t('المفتاح العام: (e, n)   ·   المفتاح الخاص: (d, n)', 'public key: (e, n)   ·   private key: (d, n)'), x0, y + 12, '#93a6c0', { size: 10.5 });
      CU.label(ctx, api.t('السرّ الوحيد: p وq. لو اتكشفوا، المفتاح اتكسر.', 'the only secret is p and q. Leak them and the key is broken.'), x0, y + 32, '#ef6472', { size: 10.5 });

      mBits.set(K.n.toString(2).length + ' bit');
      mPhi.set((K.d * K.e % K.phi) === 1n ? '1 ✓' : '✗');
      mPhi.tone('#5bd97a');
      mTrip.set(back === m ? api.t('رجعت صح', 'came back') : api.t('فشلت', 'failed'));
      mTrip.tone(back === m ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RSA مش سرّ سحري — عملية حسابية على عددين أوليين. كل ما n يكبر، التحليل بيصعب أُسّيًا، وكل ما تنكشف p أو q المفتاح بيسقط.',
      '<b>Takeaway:</b> RSA is no magic secret, just arithmetic on two primes. As n grows, factoring gets exponentially harder; the moment p or q leaks, the key falls.'));
    api.anim(function () { draw(); });
    keygen();
  }
});
