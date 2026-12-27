LAB.define({
  id: 'pedersen', num: 89, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h6l2-5 2 10 2-5h4"/></svg>',
  title: { ar: 'تعهّد بيدرسن: يجمع من غير ما يكشف', en: 'Pedersen commitment: adds without revealing' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'تعهّد C = g^v·h^r: مخفي لأنه فيه r، ملزم لأنه مش ممكن تفتحه على قيمة تانية. وضرب تعهدين = تعهد بالمجموع.', en: 'A commitment C = g^v·h^r hides because of r and binds because you cannot open it to another value. Multiplying two commitments commits to the sum.' },
  fact: {
    ar: 'تعهّد بيدرسن (1991): في زمرة فيها g وh = g^s (s مجهول للجميع)، التعهد على قيمة v بعامل عشوائي r هو C = g^v·h^r mod p. الإخفاء: أي C ممكن يطلع من أي v باختيار r مناسب، فالتعهد لوحده مايقولش حاجة. الإلزام: لو قدرت تفتح نفس C على (v,r) و(v′,r′) مختلفين، يبقى عرفت s = (v−v′)/(r′−r)، وده يحل اللوغاريتم المتقطع. الميزة اللي مالهاش بديل: التعهدات بتتجمع — C₁·C₂ = g^(v₁+v₂)·h^(r₁+r₂)، فتقدر تجمع قيم مشفّرة (الميزانية، الأصوات، أرصدة) من غير ما تكشفها. المحطة دي بتنفّذها في زمرة حقيقية p=2q+1 (q=1073741789) — تصغير معلن في المحطة وفي SOURCES.md.',
    en: 'A Pedersen commitment (1991): in a group with g and h = g^s (s unknown to everyone), the commitment to v with randomness r is C = g^v·h^r mod p. Hiding: any C can come from any v with a suitable r, so the commitment alone says nothing. Binding: if you could open the same C as both (v,r) and (v′,r′), you would have found s = (v−v′)/(r′−r), solving discrete log. The property nothing else has: commitments add — C₁·C₂ = g^(v₁+v₂)·h^(r₁+r₂) — so encrypted values (budgets, votes, balances) can be summed without being revealed. This station runs it in a real group p=2q+1 (q=1073741789) — a reduction stated here and in SOURCES.md.'
  },
  tryThis: { ar: '<b>جرّب:</b> تعهّد بقيمتين وشوف تعهد كل واحدة مختلف كل مرة (الـr بيفرق). بعدين اضربهم وافتح الناتج: بيطلع المجموع بالظبط من غير ما حد شاف القيمتين.', en: '<b>Try this:</b> commit to two values and watch each commitment differ every time (r changes). Then multiply them and open the product: it opens to the exact sum without anyone seeing either value.' },
  schematic: false,
  source: { label: 'Pedersen (1991) "Non-interactive and information-theoretic secure verifiable secret sharing"', url: 'https://link.springer.com/chapter/10.1007/3-540-46766-1_9' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var P = 2147483579n, Q = 1073741789n, G = 4n;
    var VALS = [100, 250, 400, 750];
    var i1 = 0, i2 = 1, c1 = null, c2 = null, s = null, H = null;

    var mSum = api.metric({ label: { ar: 'المجموع', en: 'Sum' } });
    var mCheck = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });

    function powm(b, e, m) { var r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
    function modq(x) { return ((x % Q) + Q) % Q; }
    function rnd() { var a = new Uint8Array(8); (self.crypto || window.crypto).getRandomValues(a); var v = 0n; for (var i = 0; i < 8; i++) v = (v << 8n) | BigInt(a[i]); return modq(v); }
    s = rnd(); H = powm(G, s, P);   // h = g^s، وs «مجهول» عمليًا لأي طرف
    function commit(v, r) { return (powm(G, BigInt(v), P) * powm(H, r, P)) % P; }
    function open(C, v, r) { return commit(v, r) === C; }

    function deal() {
      var r1 = rnd(), r2 = rnd();
      c1 = { v: VALS[i1], r: r1, C: commit(BigInt(VALS[i1]), r1) };
      c2 = { v: VALS[i2], r: r2, C: commit(BigInt(VALS[i2]), r2) };
      draw();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'القيمة الأولى', en: 'First value' }, value: '0',
      options: VALS.map(function (v, i) { return { value: String(i), label: { ar: String(v), en: String(v) } }; }),
      onchange: function (v) { i1 = parseInt(v, 10); deal(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'القيمة التانية', en: 'Second value' }, value: '1',
      options: VALS.map(function (v, i) { return { value: String(i), label: { ar: String(v), en: String(v) } }; }),
      onchange: function (v) { i2 = parseInt(v, 10); deal(); }
    });
    api.ui.button(api.panel, { label: { ar: 'تعهّد جديد (r جديد)', en: 'New commitments (new r)' }, primary: true, onclick: deal });
    CU.note(api.panel, api.t(
      '<b>الفكرة:</b> التعهد بيخبّي القيمة ويثبتها في نفس الوقت. الضرب بيحافظ على الاتنين، فالطرف اللي بيجمع الأرقام مايشوفهاش.',
      '<b>The idea:</b> a commitment hides a value and pins it at once. Multiplication preserves both, so whoever totals the numbers never sees them.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      CU.label(ctx, 'p = 2q+1 ,  g = 4 ,  h = g^s (' + api.t('s مجهول', 's unknown') + ')', x, y, '#93a6c0', { size: 10 }); y += 22;
      CU.label(ctx, 'C1 = g^' + c1.v + '·h^r1 = ' + c1.C.toString(16).slice(0, 22) + '…', x, y, '#37d6c2', { size: 10 }); y += 18;
      CU.label(ctx, 'C2 = g^' + c2.v + '·h^r2 = ' + c2.C.toString(16).slice(0, 22) + '…', x, y, '#37d6c2', { size: 10 }); y += 22;
      var prod = (c1.C * c2.C) % P;
      var sum = c1.v + c2.v, rsum = modq(c1.r + c2.r);
      CU.label(ctx, 'C1·C2 = ' + prod.toString(16).slice(0, 22) + '…', x, y, '#9a8cf8', { size: 10 }); y += 20;
      var ok = open(prod, BigInt(sum), rsum);
      CU.label(ctx, api.t('فتح الناتج على ', 'open the product to ') + sum + ': ' + (ok ? api.t('✓ مطابق', '✓ matches') : '✗'), x, y, ok ? '#5bd97a' : '#ef6472', { size: 11 }); y += 22;
      CU.label(ctx, api.t('ولا حد شاف ', 'and nobody saw ') + c1.v + api.t(' ولا ', ' or ') + c2.v + api.t(' — التعهدات بس.', ' — only the commitments.'), x, y, '#8ea0bb', { size: 10 }); y += 20;
      CU.label(ctx, api.t('الإلزام: فتح C1 على قيمة تانية = حل اللوغاريتم المتقطع.', 'Binding: opening C1 to another value would solve discrete log.'), x, y, '#5d708c', { size: 9 });
      mSum.set(String(sum));
      mCheck.set(ok ? api.t('مطابق', 'match') : api.t('فشل', 'fail'));
    }

    api.setTakeaway(api.t(
      'التعهدات هي الطوب اللي بتتبني بيه الإثباتات: مدى، أصوات، ميزانيات. بتخبّي وبتلزم، وبتتجمع — وده اللي بيخلي «احسب من غير ما تشوف» ممكن.',
      'Commitments are the brick zero-knowledge proofs are built from: ranges, votes, budgets. They hide, they bind, and they add — which is what makes "compute without seeing" possible.'));
    deal();
    api.anim(function () { draw(); });
  }
});
