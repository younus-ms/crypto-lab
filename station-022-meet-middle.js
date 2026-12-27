LAB.define({
  id: 'meet-middle', num: 22, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h6v12H4zM14 6h6v12h-6z"/><path d="M10 12h4"/><path d="M12 9l2 3-2 3"/></svg>',
  title: { ar: '2DES مش ضعف المفتاح: التلاقي في المنتصف', en: '2DES is not double the security: meet in the middle' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'تشفير مرتين بمفتاحين مش بيدي 2×الأمان، ولا حتى مفتاح 112 بت فعليًا — الترتيب الوسط بيسمح بهجوم 2⁵⁷.', en: 'Encrypting twice with two keys does not double security: the middle value allows a 2⁵⁷ attack, not 2¹¹².' },
  fact: {
    ar: 'لو شفّرت مرتين بمفتاحين مستقلين (2DES)، مساحة المفاتيح نظريًا 2¹¹². لكن هجوم «التلاقي في المنتصف» بيشتغل في 2⁵⁶ خطوة و2⁵⁶ ذاكرة: احسب كل E_K1(P) للمفاتيح المحتملة وخزّنها، احسب كل D_K2(C) ودوّر على تطابق. التطابق بيعطي المفتاحين. النتيجة: 2DES أضعف من 3DES وأضعف من AES-128 بكتير، ومفيش داعي ليه. الحل الحديث: مفتاح أطول بخوارزمية مصممة له (AES-256) مش تكرار التشفير.',
    en: 'Encrypting twice with independent keys gives a nominal 2¹¹² keyspace. But meet-in-the-middle works in about 2⁵⁶ steps with 2⁵⁶ memory: compute every E_K1(P), store it, then compute every D_K2(C) and look for a match. The match reveals both keys. So 2DES is weaker than 3DES and far weaker than AES-128, with no reason to exist. The modern answer is a longer key in a cipher designed for it (AES-256), not repeated encryption.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «عدد البتات في المفتاح» وشوف منحنى التكلفة: 2DES بيفضل عند تكلفة مفتاح واحد، و3DES/AES بيقفزوا.',
    en: '<b>Try this:</b> move the key-size control and watch the cost curve: 2DES stays at the cost of a single key while 3DES and AES jump.'
  },
  schematic: true,
  source: { label: 'Meet-in-the-middle attack (Wikipedia) and NIST SP 800-57 key sizes', url: 'https://en.wikipedia.org/wiki/Meet-in-the-middle_attack' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var bits = 56;
    var mWork = api.metric({ label: { ar: 'خطوات الهجوم', en: 'Attack work' } });
    var mMem = api.metric({ label: { ar: 'الذاكرة', en: 'Memory' } });
    var mSec = api.metric({ label: { ar: 'أمان فعلي', en: 'Real security' }, unit: 'bit' });

    api.ui.slider(api.panel, {
      label: { ar: 'طول المفتاح', en: 'Key size' }, min: 40, max: 256, step: 8, value: 56,
      format: function (v) { return v + ' bit'; }, oninput: function (v) { bits = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>الفكرة العامة:</b> أي تشفير متعدد الطبقات بيتقاس بأضعف طريق للهجوم، مش بمجموع أطوال المفاتيح. الحساب هنا تقديري بمعدل 10¹⁸ مفتاح/ثانية (عتاد متخصص).', '<b>The general point:</b> any multi-layer encryption is judged by its cheapest attack path, not by the sum of key lengths. Numbers here are estimates at 10¹⁸ keys per second (specialised hardware).'));

    function fmtPow(exp) {
      if (exp > 40) return '2^' + exp;
      return CR.fmt(Math.pow(2, exp), 0);
    }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      // 2DES: 2^56 خطوة بغض النظر عن طول المفتاح (المفتاحان مستقلان)
      var work = Math.min(bits, 57), mem = Math.min(bits, 56);
      var x0 = 30, y0 = 56, gw = w - 60;
      var bars = [
        { t: 'DES (56)', v: 56, c: '#ef6472' },
        { t: '2DES (2×56)', v: 57, c: '#ef6472' },
        { t: '3DES (2-key)', v: 112, c: '#f7b23f' },
        { t: 'AES-128', v: 128, c: '#5bd97a' },
        { t: 'AES-256', v: 256, c: '#37d6c2' }
      ];
      bars.forEach(function (b, i) {
        var y = y0 + i * 34;
        CU.label(ctx, b.t, x0, y + 12, '#93a6c0', { size: 10.5 });
        var frac = Math.min(1, b.v / 256);
        CU.bar(ctx, x0 + 96, y, gw - 150, 16, frac, b.c, 'rgba(120,150,190,0.12)');
        CU.label(ctx, b.v + ' bit', w - 24, y + 12, b.c, { size: 10.5, align: 'right', mono: true });
      });

      // سجل الهجوم: خطوتان
      CU.label(ctx, api.t('هجوم التلاقي في المنتصف', 'meet-in-the-middle'), x0, y0 + 190, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '1) ' + api.t('خزّن 2⁵⁶ قيمة E_K1(P)', 'store 2^56 values of E_K1(P)'), x0, y0 + 208, '#9a8cf8', { size: 10, mono: false });
      CU.label(ctx, '2) ' + api.t('احسب D_K2(C) ودوّر على تطابق', 'compute D_K2(C) and look for a match'), x0, y0 + 224, '#9a8cf8', { size: 10 });
      CU.label(ctx, api.t('التكلفة الكلية ≈ 2⁵⁷ عملية + 2⁵⁶ ذاكرة — مش 2¹¹²', 'total cost ≈ 2^57 operations + 2^56 memory, not 2^112'), x0, y0 + 246, '#f7b23f', { size: 11 });

      mWork.set('2^57');
      mMem.set('2^56');
      mSec.set('57');
      mSec.tone('#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مضاعفة التشفير مش مضاعفة الأمان. المفتاح الأطول لازم يكون في خوارزمية مصممة له، والهجمات بتستهدف الترتيب الوسط مش الطبقة الأخيرة.',
      '<b>Takeaway:</b> Doubling the encryption does not double the security. A longer key must come from a cipher designed for it, and attacks aim at the middle value, not the outer layer.'));
    api.anim(function () { draw(); });
    draw();
  }
});
