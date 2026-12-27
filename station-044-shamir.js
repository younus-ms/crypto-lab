LAB.define({
  id: 'shamir', num: 44, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="18" r="2"/><circle cx="12" cy="10" r="2"/><circle cx="18" cy="6" r="2"/><path d="M6 18l6-8 6-4"/></svg>',
  title: { ar: 'تقسيم السرّ: 3 من 5 يفتحوا، 2 ما يفتحوش', en: 'Secret sharing: any 3 of 5 open it, 2 do not' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'السرّ بيتحوّل لنقاط على متعددة حدود. أي k نقطة بتعيد رسم المنحنى، وأقل من k ما بتقولش حاجة.', en: 'The secret becomes points on a polynomial. Any k points redraw the curve; fewer than k say nothing.' },
  fact: {
    ar: 'تقسيم شامير: بنحوّل السرّ لمعامل ثابت في متعددة حدود درجة k−1، والباقي معاملات عشوائية. كل شريحة = نقطة (x, y) على المنحنى. أي k نقطة بتحدد متعددة الحدود دي بشكل وحيد، فالسرّ (قيمة المنحنى عند x=0) بيتحسب بالاستيفاء. وأي k−1 نقطة بتسيب كل قيم x=0 ممكنة بالتساوي — يعني صفر معلومة، مش «صعوبة حسابية» بل استحالة معلوماتية. هنا الحساب في GF(2⁸) (نفس حقل AES)، فكل بايت بيتقسم لوحده.',
    en: 'Shamir’s scheme: put the secret in the constant term of a degree k−1 polynomial and pick the other coefficients at random. Each share is a point (x, y) on the curve. Any k points determine that polynomial uniquely, so the secret, its value at x = 0, is recovered by interpolation. Any k−1 points leave every value at x = 0 equally possible: zero information, not “hard to compute” but impossible in the information-theoretic sense. The arithmetic here is in GF(2⁸), the same field AES uses, so each byte is split on its own.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختر شريحتين وشوف النتيجة (مش السرّ). اختار تلاتة وشوف السرّ بيرجع. جرّب مجموعات مختلفة من التلاتة: كلها بتوصل لنفس النتيجة.',
    en: '<b>Try this:</b> pick two shares and watch the result miss the secret. Pick three and it returns. Try different triples: every one lands on the same answer.'
  },
  schematic: false,
  source: { label: 'Shamir (1979), “How to share a secret”; GF(2⁸) field as in FIPS-197 §4', url: 'https://dl.acm.org/doi/10.1145/359168.359176' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var secret = 'COLD-WALLET-7';
    var K = 3, N = 5;
    var shares = CR.shamirSplit(CR.utf8(secret), K, N);
    var sel = [true, true, true, false, false];

    var mCount = api.metric({ label: { ar: 'الشرائح المختارة', en: 'Shares picked' } });
    var mOut = api.metric({ label: { ar: 'النتيجة', en: 'Result' } });
    var mOk = api.metric({ label: { ar: 'السرّ؟', en: 'The secret?' } });

    for (var i = 0; i < N; i++) {
      (function (idx) {
        var btn = CU.action(api.panel, api.t('شريحة ' + (idx + 1) + ' ✓', 'share ' + (idx + 1) + ' ✓'), function () {
          sel[idx] = !sel[idx];
          btn.setLabel(api.t('شريحة ' + (idx + 1) + (sel[idx] ? ' ✓' : ' ✗'), 'share ' + (idx + 1) + (sel[idx] ? ' ✓' : ' ✗')));
          draw();
        });
        if (!sel[idx]) btn.setLabel(api.t('شريحة ' + (idx + 1) + ' ✗', 'share ' + (idx + 1) + ' ✗'));
      })(i);
    }
    CU.note(api.panel, api.t(
      '<b>مهم:</b> الشريحة الواحدة ما بتكشفش أي بايت من السرّ — حتى لو عندك 2 من 3، كل قيمة ممكنة للسرّ لسه بنفس الاحتمال. ده اللي بيفرّقه عن التشفير العادي.',
      '<b>Important:</b> a share reveals no byte of the secret. Even holding 2 of 3 leaves every possible secret equally likely. That is what separates this from ordinary encryption.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var chosen = shares.filter(function (s, i) { return sel[i]; });
      var out = chosen.length >= K ? CR.fromUtf8(CR.shamirCombine(chosen)) : null;
      var x0 = 26, y = 34;

      CU.label(ctx, api.t('الشرائح (x، وأول 8 بايتات)', 'shares (x and the first 8 bytes)'), x0, y, '#93a6c0', { size: 10 });
      y += 18;
      var cw = 22;
      shares.forEach(function (s, i) {
        CU.label(ctx, 'x=' + s.x, x0, y, sel[i] ? '#5bd97a' : '#6b7f99', { size: 10, mono: true });
        CU.hexGrid(ctx, x0 + 44, y - 9, s.y.slice(0, 8), { cw: cw, ch: 16, cols: 8, size: 8, color: sel[i] ? '#5bd97a' : '#6b7f99' });
        y += 22;
      });

      y += 8;
      CU.label(ctx, api.t('إعادة التركيب', 'reconstruction'), x0, y, '#93a6c0', { size: 10 });
      y += 20;
      if (chosen.length < K) {
        CU.label(ctx, api.t('محتاج ' + K + ' شرائح على الأقل — الـ' + chosen.length + ' اللي عندك ما بيكفيش', 'needs at least ' + K + ' shares; you have ' + chosen.length), x0, y, '#f7b23f', { size: 11 });
        CU.label(ctx, api.t('احتمالات السرّ: 256^' + secret.length + ' (كل قيمة ممكنة)', 'possible secrets: 256^' + secret.length + ' (every value)'), x0, y + 20, '#6b7f99', { size: 10 });
      } else {
        CU.label(ctx, '\u202A' + (out || '') + '\u202C', x0, y, out === secret ? '#5bd97a' : '#ef6472', { size: 15, mono: true });
        CU.label(ctx, api.t('الاستيفاء اللاجرانجي عند x = 0 رجّع السرّ', 'Lagrange interpolation at x = 0 returned the secret'), x0, y + 24, '#93a6c0', { size: 10 });
      }

      mCount.set(chosen.length + '/' + N);
      mOut.set(chosen.length >= K ? (out === secret ? api.t('السرّ', 'the secret') : api.t('خطأ', 'wrong')) : api.t('مجهول', 'unknown'));
      mOut.tone(chosen.length >= K && out === secret ? '#5bd97a' : '#f7b23f');
      mOk.set(out === secret ? api.t('نعم', 'yes') : api.t('لا', 'no'));
      mOk.tone(out === secret ? '#5bd97a' : '#6b7f99');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرّ مش مخزّن في مكان واحد ولا محمي بكلمة سر. k من n بيفتحوه، وأقل من k ما عندهم أي معلومة — مش صعوبة، استحالة.',
      '<b>Takeaway:</b> the secret is in no single place and behind no password. Any k of n open it, and fewer than k hold no information at all: not difficulty, impossibility.'));
    api.anim(function () { draw(); });
    draw();
  }
});
