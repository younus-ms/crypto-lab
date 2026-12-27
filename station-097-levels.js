LAB.define({
  id: 'levels', num: 97, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 20h16"/><path d="M7 20v-6M12 20V8M17 20v-9"/></svg>',
  title: { ar: 'بتات الأمان: الرقم اللي بيقارن الخوارزميات', en: 'Bits of security: the number that compares algorithms' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'مفتاح 2048 بت مش معناه 2048 بت أمان. الرقم الصح هو تكلفة أفضل هجوم معروف — وبيتغيّر مع الكم.', en: 'A 2048-bit key does not mean 2048 bits of security. The real number is the cost of the best known attack, and it changes with quantum machines.' },
  fact: {
    ar: '«بتات الأمان» هي لوغاريتم تكلفة أفضل هجوم معروف. NIST SP 800-57 بيحدد المستويات: 112 و128 و192 و256. RSA-2048 بيدي 112 بت فقط (لأن التحليل بالغربال العام أسرع من التجربة الشاملة)، وRSA-3072 بيدي 128. ECDSA P-256 بيدي 128 لأن أفضل هجوم عليه جذر مربع. AES-128 بيدي 128 كلاسيكيًا و64 أمام جروفر، عشان كده المعيار بيفضّل 256. التصادم في SHA-256 بيدي 128 (حدّ عيد الميلاد، محطة 84)، وما قبل الصورة 256. وخوارزميات ما بعد الكم بتتصنّف بفئات NIST (1–5) مش ببتات مباشرة: ML-KEM-768 وML-DSA-65 في الفئة 3، يعني مكافئ AES-192 في صعوبة الكسر. المحطة دي بتحسب الزمن الفعلي من عدد البتات بمعدل عمليات معلن.',
    en: '"Bits of security" is the logarithm of the cost of the best known attack. NIST SP 800-57 defines the levels: 112, 128, 192, 256. RSA-2048 gives only 112 bits (the general number field sieve beats brute force) and RSA-3072 gives 128. ECDSA P-256 gives 128 because the best attack is a square root. AES-128 gives 128 classically and 64 against Grover, which is why the standard prefers 256. Collisions in SHA-256 give 128 (the birthday bound, station 84) while preimages give 256. Post-quantum algorithms are graded by NIST categories (1–5) rather than plain bits: ML-KEM-768 and ML-DSA-65 sit in category 3, equivalent to AES-192 in breaking difficulty. This station computes the actual time from the bit count at a stated operation rate.'
  },
  tryThis: { ar: '<b>جرّب:</b> قارن RSA-2048 بـAES-128: الأول 112 بت والتاني 128. بعدين شوف عمود الكم: AES-128 بينزل لنصه، وRSA بينزل لصفر.', en: '<b>Try this:</b> compare RSA-2048 with AES-128: 112 bits against 128. Then look at the quantum column: AES-128 halves while RSA drops to zero.' },
  schematic: false,
  source: { label: 'NIST SP 800-57 Part 1 Rev 5 (Table 2); FIPS 203/204 categories; NIST IR 8105', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var ROWS = [
      { name: 'RSA-2048', bits: 112, q: 0, note: { ar: 'تحليل بالغربال العام', en: 'general number field sieve' } },
      { name: 'RSA-3072', bits: 128, q: 0, note: { ar: 'تحليل', en: 'factoring' } },
      { name: 'ECDSA P-256', bits: 128, q: 0, note: { ar: 'جذر مربع على المنحنى', en: 'square root on the curve' } },
      { name: 'AES-128', bits: 128, q: 64, note: { ar: 'جروفر بينصّف', en: 'Grover halves it' } },
      { name: 'AES-256', bits: 256, q: 128, note: { ar: 'الأمان بعد الكم', en: 'the post-quantum floor' } },
      { name: 'SHA-256 (تصادم)', bits: 128, q: 85, note: { ar: 'حدّ عيد الميلاد', en: 'birthday bound' } },
      { name: 'SHA-256 (ما قبل الصورة)', bits: 256, q: 128, note: { ar: 'البحث الكامل', en: 'full search' } },
      { name: 'ML-KEM-768', bits: 192, q: 192, note: { ar: 'فئة NIST 3', en: 'NIST category 3' } },
      { name: 'ML-DSA-65', bits: 192, q: 192, note: { ar: 'فئة NIST 3', en: 'NIST category 3' } }
    ];
    var sel = 0;
    var mB = api.metric({ label: { ar: 'بتات كلاسيكية', en: 'Classical bits' } });
    var mQ = api.metric({ label: { ar: 'بتات كمية', en: 'Quantum bits' } });
    var mT = api.metric({ label: { ar: 'زمن الكسر', en: 'Break time' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الخوارزمية', en: 'Algorithm' }, value: '0',
      options: ROWS.map(function (r, i) { return { value: String(i), label: { ar: r.name, en: r.name } }; }),
      onchange: function (v) { sel = parseInt(v, 10); draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>اقرأ الرقم صح:</b> 128 بت يعني 2¹²⁸ عملية، مش «128 بت في المفتاح». والكم مش بيضرب الرقم في نص، بيغيّر الخوارزمية نفسها (شور) أو بينصّفه (جروفر).',
      '<b>Read the number right:</b> 128 bits means 2¹²⁸ operations, not "a 128-bit key". Quantum does not halve a number, it changes the algorithm (Shor) or halves the exponent (Grover).'));

    function years(bits) {
      // بمعدل 2^40 عملية/ثانية (حاسوب سريع جدًا) — الزمن بالسنين
      if (bits === 0) return api.t('مكسور', 'broken');
      var log10 = bits * Math.log10(2) - Math.log10(Math.pow(2, 40) * 3.15576e7);
      if (log10 > 15) return '10^' + Math.round(log10) + api.t(' سنة', ' years');
      return Math.round(Math.pow(10, log10)).toLocaleString('en-US') + api.t(' سنة', ' years');
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, api.t('بتات الأمان لكل خوارزمية (أفضل هجوم معروف):', 'bits of security per algorithm (best known attack):'), x, y, '#93a6c0', { size: 10 });
      y += 22;
      var bwMax = Math.min(360, w - 2 * x - 260);
      for (i = 0; i < ROWS.length; i++) {
        var r = ROWS[i], yy = y + i * 20, on = i === sel;
        CU.label(ctx, r.name, x, yy, on ? '#f7b23f' : '#8ea0bb', { size: 9 });
        ctx.fillStyle = on ? '#37d6c2' : 'rgba(55,214,194,0.35)';
        ctx.fillRect(x + 150, yy - 7, (r.bits / 256) * bwMax, 9);
        CU.label(ctx, String(r.bits), x + 158 + (r.bits / 256) * bwMax, yy, on ? '#e7eefc' : '#5d708c', { size: 9 });
        if (r.q !== r.bits) {
          ctx.fillStyle = on ? '#9a8cf8' : 'rgba(154,140,248,0.3)';
          ctx.fillRect(x + 150, yy - 1, (r.q / 256) * bwMax, 4);
        }
      }
      y += ROWS.length * 20 + 10;
      var r0 = ROWS[sel];
      CU.label(ctx, api.t('المختار: ', 'selected: ') + r0.name + ' — ' + api.t(r0.note.ar, r0.note.en), x, y, '#cfd9ea', { size: 10 }); y += 18;
      CU.label(ctx, api.t('كلاسيكي: ', 'classical: ') + r0.bits + api.t(' بت · كمي: ', ' bits · quantum: ') + (r0.q === 0 ? api.t('صفر (شور)', 'zero (Shor)') : r0.q + api.t(' بت', ' bits')), x, y, '#8ea0bb', { size: 10 }); y += 18;
      CU.label(ctx, api.t('زمن الكسر بمعدل 2⁴⁰ عملية/ثانية: ', 'break time at 2^40 ops/s: ') + years(r0.bits), x, y, '#f7b23f', { size: 10 });
      mB.set(String(r0.bits));
      mQ.set(r0.q === 0 ? api.t('مكسور', 'broken') : String(r0.q));
      mT.set(years(r0.bits));
    }

    api.setTakeaway(api.t(
      'المقارنة بين الخوارزميات بتتعمل بالبتات مش بطول المفتاح. والقرار الهندسي: 128 بت كلاسيكي حد أدنى، وما بعد الكم بيحتاج 256 للمتماثل وفئة 3 على الأقل للشبكات.',
      'Comparing algorithms happens in bits, not key length. The engineering call: 128 bits classical as a floor, and post-quantum needs 256 for symmetric and at least category 3 for lattices.'));
    draw();
    api.anim(function () { draw(); });
  }
});
