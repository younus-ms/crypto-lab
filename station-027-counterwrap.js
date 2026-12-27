LAB.define({
  id: 'counter-wrap', num: 27, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v4h-4"/></svg>',
  title: { ar: 'العدّاد بيلف: أول لفة = آخر لفة', en: 'Counter wrap: the first lap meets the last' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'عدّاد 32 بت مع بلوك 16 بايت = 64 جيجابايت قبل التكرار. بعده الـ keystream بيبدأ من الأول.', en: 'A 32-bit counter with 16-byte blocks allows 64 GB before repetition; after that the keystream starts over.' },
  fact: {
    ar: 'في CTR/GCM العدّاد عدّاد رقمي: بعد 2^n بلوك بيلف للصفر. لو نفس الـ nonce اتستخدم، الـ keystream بيتكرر، والتشفير بيبقى XOR بين رسالتين — نفس مشكلة إعادة استخدام المفتاح. العدّاد 32 بت × 16 بايت = 64 جيجابايت لكل nonce، وده ممكن يتعدى في نسخ احتياطي واحد أو فيديو. الحل: عدّاد 64 بت، أو nonce جديد قبل اللف، أو وضع بيمنع اللف أصلًا. GCM بيرفض يشفّر أكتر من 2³²−2 بلوك لنفس الـ nonce.',
    en: 'In CTR and GCM the counter is a number: after 2^n blocks it wraps to zero. With the same nonce the keystream repeats, and encryption collapses into an XOR of two messages, the same failure as key reuse. A 32-bit counter with 16-byte blocks gives 64 GB per nonce, which a single backup or video can exceed. The fixes are a 64-bit counter, a fresh nonce before the wrap, or a mode that forbids the wrap at all. GCM itself refuses to encrypt more than 2³²−2 blocks under one nonce.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> صغّر عدد بتات العدّاد وشوف الحد الأقصى بيتقلّ. عند 32 بت شوف الـ 64 جيجابايت — رقم بيتعدى في نسخة احتياطية واحدة.',
    en: '<b>Try this:</b> shrink the counter width and watch the limit fall. At 32 bits the ceiling is 64 GB, which a single backup can exceed.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-38D §8.3 — GCM invocation limits', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var cbits = 32;
    var mMax = api.metric({ label: { ar: 'أقصى بيانات', en: 'Max data' } });
    var mBlocks = api.metric({ label: { ar: 'عدد البلوكات', en: 'Blocks' } });
    var mRisk = api.metric({ label: { ar: 'الخطر', en: 'Risk' } });

    api.ui.slider(api.panel, {
      label: { ar: 'عرض العدّاد', en: 'Counter width' }, min: 16, max: 64, step: 8, value: 32,
      format: function (v) { return v + ' bit'; }, oninput: function (v) { cbits = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>قاعدة عملية:</b> خزّن «كم بلوك اتشفّر بالـ nonce ده» في التطبيق. لما يقرب من الحد، غيّر الـ nonce (أو المفتاح) قبل اللف — مش بعده.', '<b>Practical rule:</b> track how many blocks have been encrypted under a nonce. As the limit approaches, rotate the nonce (or the key) before the wrap, not after.'));

    function humanBytes(n) {
      var u = [[1e12, 'TB'], [1e9, 'GB'], [1e6, 'MB'], [1e3, 'KB']];
      for (var i = 0; i < u.length; i++) if (n >= u[i][0]) return (n / u[i][0]).toFixed(1) + ' ' + u[i][1];
      return n + ' B';
    }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var blocks = Math.pow(2, cbits), bytes = blocks * 16;
      var x0 = 26, y0 = 56, gw = w - 52;
      CU.label(ctx, api.t('مساحة العدّاد', 'counter space'), x0, y0 - 12, '#93a6c0', { size: 10.5 });
      // شريط يوضح المساحة ونقطة اللف
      var frac = Math.min(1, (cbits - 16) / 48);
      CU.bar(ctx, x0, y0, gw, 20, 1, 'rgba(120,150,190,0.18)', 'rgba(120,150,190,0.10)');
      CU.bar(ctx, x0, y0, gw * frac, 20, 1, '#9a8cf8', 'transparent');
      CU.label(ctx, '2^' + cbits + ' ' + api.t('بلوك', 'blocks'), x0, y0 + 40, '#eaf1fa', { size: 13 });
      CU.label(ctx, api.t('= ', '= ') + (bytes > 1e12 ? (bytes / 1e12).toFixed(1) + ' TB' : humanBytes(bytes)) + ' ' + api.t('لكل nonce', 'per nonce'),
        x0, y0 + 62, '#37d6c2', { size: 13 });

      // بعد اللف: التيار بيتكرر
      CU.label(ctx, api.t('عند اللف', 'at the wrap'), x0, y0 + 96, '#93a6c0', { size: 10.5 });
      for (var i = 0; i < 8; i++) {
        var v = i < 4 ? i : i - 4;
        CU.box(ctx, x0 + i * 44, y0 + 104, 38, 22, i < 4 ? 'rgba(55,214,194,0.14)' : 'rgba(239,100,114,0.14)', i < 4 ? 'rgba(55,214,194,0.5)' : 'rgba(239,100,114,0.6)', 5);
        CU.label(ctx, '#' + v, x0 + i * 44 + 19, y0 + 119, i < 4 ? '#37d6c2' : '#ef6472', { align: 'center', size: 9.5, mono: true });
      }
      CU.label(ctx, api.t('بعد اللف: نفس البلوكات بترجع — نفس الـ keystream', 'after the wrap: the same blocks return, so the same keystream'), x0, y0 + 146, '#ef6472', { size: 10.5 });

      mMax.set(bytes > 1e12 ? (bytes / 1e12).toFixed(1) + ' TB' : humanBytes(bytes));
      mBlocks.set('2^' + cbits);
      mRisk.set(cbits <= 32 ? api.t('عالي', 'high') : api.t('منخفض', 'low'));
      mRisk.tone(cbits <= 32 ? '#ef6472' : '#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> العدّاد مساحة محدودة مش لانهائية. أي تطبيق بيشفّر تيار طويل لازم يحسب الحد ده ويلف المفتاح قبله — وإلا رجع لنفس مشكلة تكرار المفتاح.',
      '<b>Takeaway:</b> A counter is a finite space. Any application encrypting a long stream must compute that limit and rotate before it, or it falls back into key reuse.'));
    api.anim(function () { draw(); });
    draw();
  }
});
