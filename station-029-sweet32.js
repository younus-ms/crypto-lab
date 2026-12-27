LAB.define({
  id: 'sweet32', num: 29, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="4" width="7" height="7" rx="1"/><rect x="4" y="13" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/><path d="M6 15l4 4M18 15l-4 4"/></svg>',
  title: { ar: 'بلوك 64 بت بيكسر بالحجم: Sweet32', en: 'A 64-bit block breaks with volume: Sweet32' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'بلوك 64 بت = 2³² بلوك لحد احتمال تصادم حقيقي. تيار 32 جيجابايت كفاية لكسر السرّية.', en: 'A 64-bit block reaches a real collision probability around 2³² blocks: a 32 GB stream is enough to break confidentiality.' },
  fact: {
    ar: 'احتمال تصادم في بلوك بحجم n بت بعد q بلوك ≈ q²/2^(n+1). لبلوك 64 بت (3DES، Blowfish، IDEA) بعد 2³² بلوك (32 جيجابايت) الاحتمال يبقى معتبر، وبعدها المهاجم بيعرف إن بلوكين بنفس القيمة — ولو البيانات معروفة جزئيًا بيستخرج معلومات. هجوم Sweet32 (2016) أثبت ده عمليًا على 3DES في TLS. لبلوك 128 بت (AES) الرقم بيبقى 2⁶⁴ بلوك = 256 إكسابايت، وده مش عملي. الدرس: حجم البلوك جزء من الأمان زي طول المفتاح.',
    en: 'The collision probability for an n-bit block after q blocks is about q²/2^(n+1). With a 64-bit block (3DES, Blowfish, IDEA) that becomes significant around 2³² blocks, 32 GB, after which an attacker knows two blocks hold the same value and can extract information if any plaintext is known. The Sweet32 attack (2016) demonstrated this against 3DES in TLS. A 128-bit block (AES) pushes the number to 2⁶⁴ blocks, 256 exabytes, which is not practical. Block size is part of security, just like key length.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك حجم البيانات وشوف المنحنى لبلوك 64 بت بيقترب من 1 بسرعة، ولـ 128 بت بيفضل قريب من صفر.',
    en: '<b>Try this:</b> move the data volume and watch the 64-bit curve race to 1 while the 128-bit curve stays near zero.'
  },
  schematic: false,
  source: { label: 'Sweet32 (Bhargavan & Leurent, 2016) — birthday bound on 64-bit blocks', url: 'https://sweet32.info/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var gb = 32;
    var m64 = api.metric({ label: { ar: 'تصادم 64 بت', en: '64-bit collision' } });
    var m128 = api.metric({ label: { ar: 'تصادم 128 بت', en: '128-bit collision' } });
    var mBlocks = api.metric({ label: { ar: 'عدد البلوكات', en: 'Blocks' } });

    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Data volume' }, min: 1, max: 512, step: 1, value: gb,
      format: function (v) { return v + ' GB'; }, oninput: function (v) { gb = v; draw(); }
    });
    CU.note(api.panel, api.t('<b>ليه 32 جيجابايت؟</b> 2³² بلوك × 16 بايت = 64 جيجابايت نظريًا، والاحتمال بيبقى معتبر عند نص الرقم تقريبًا (2³¹) — وده اللي اتقاس عمليًا في Sweet32 على اتصالات TLS طويلة.', '<b>Why 32 GB?</b> 2³² blocks of 16 bytes is 64 GB in theory, and the probability becomes significant around half that (2³¹), which is what Sweet32 measured on long-lived TLS connections.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var bytes = gb * 1e9, blocks64 = bytes / 8, blocks128 = bytes / 16;
      var p64 = Math.min(1, Math.pow(blocks64, 2) / Math.pow(2, 65));
      var p128 = Math.pow(blocks128, 2) / Math.pow(2, 129);

      var x0 = 30, y0 = 56, gw = w - 60, gh = h * 0.42;
      CU.label(ctx, api.t('احتمال تصادم البلوكات مقابل حجم البيانات', 'block collision probability against data volume'), x0, y0 - 10, '#93a6c0', { size: 10.5 });
      // منحنيان: 64 و128 بت
      function curve(bits, color) {
        ctx.beginPath();
        for (var i = 0; i <= 100; i++) {
          var g = 1 + i * 5.11;  // GB
          var bl = g * 1e9 / (bits / 8);
          var p = Math.min(1, Math.pow(bl, 2) / Math.pow(2, bits + 1));
          var x = x0 + (i / 100) * gw, y = y0 + gh - Math.min(1, p) * gh;
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
      }
      curve(64, '#ef6472'); curve(128, '#5bd97a');
      // المحور
      for (var k = 0; k <= 4; k++) {
        CU.label(ctx, Math.round(k * 128) + ' GB', x0 + (k / 4) * gw, y0 + gh + 14, '#6b7f99', { align: 'center', size: 9 });
      }
      var px = x0 + ((gb - 1) / 511) * gw;
      ctx.strokeStyle = 'rgba(247,178,63,0.8)'; ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.moveTo(px, y0); ctx.lineTo(px, y0 + gh); ctx.stroke(); ctx.setLineDash([]);
      CU.label(ctx, api.t('64 بت (3DES/Blowfish)', '64-bit (3DES/Blowfish)'), x0 + 8, y0 + 16, '#ef6472', { size: 10 });
      CU.label(ctx, api.t('128 بت (AES)', '128-bit (AES)'), x0 + 8, y0 + 32, '#5bd97a', { size: 10 });

      m64.set(p64 > 0.001 ? (p64 * 100).toFixed(2) + '%' : (p64).toExponential(1));
      m128.set(p128 < 1e-6 ? p128.toExponential(1) : (p128 * 100).toFixed(6) + '%');
      mBlocks.set(CR.fmt(Math.round(blocks128), 0));
      m64.tone(p64 > 0.05 ? '#ef6472' : '#93a6c0');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> بلوك 64 بت حد أقصى حقيقي للبيانات، مش تفصيلة نظرية. AES ببلوك 128 بت بيدّي مساحة أكبر بكتير — وده سبب كافٍ لعدم استخدام 3DES في أنظمة جديدة.',
      '<b>Takeaway:</b> A 64-bit block is a hard data ceiling, not a theoretical detail. AES with a 128-bit block gives far more room, and that alone is reason enough not to use 3DES in new systems.'));
    api.anim(function () { draw(); });
    draw();
  }
});
