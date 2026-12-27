LAB.define({
  id: 'sri', num: 92, category: 'defenses',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>',
  title: { ar: 'سلامة المحتوى: الصفحة ترفض الملف اللي اتغيّر', en: 'Subresource integrity: the page refuses a changed file' },
  subtitle: { ar: 'الدفاعات', en: 'Defenses' },
  card: { ar: 'الوسم بيتحدد فيه هاش الملف. لو الـCDN اتغير أو اتاخد، المتصفح بيرفض التشغيل قبل ما الكود يشتغل.', en: 'The tag pins the file hash. If the CDN changes or is taken over, the browser refuses to run the code at all.' },
  fact: {
    ar: 'لما صفحتك بتحمّل سكربت من CDN، الـCDN ده بقى جزء من حدود ثقتك: لو اتاخد أو غيّر الملف، الكود بيشتغل في صفحتك بكل صلاحياتك. Subresource Integrity (SRI) بيحل ده بربط الملف بهاش: &lt;script src="…" integrity="sha384-…"&gt;. المتصفح بيحسب الهاش وبيقارن؛ لو اختلف، الملف ما بيتنفذش خالص. ده بيمنع التعديل الصامت، لكنه مايمنعش إن الملف الأصلي نفسه كان خبيث — وده الفرق بين سلامة المحتوى والثقة في المصدر. عشان التحديثات، أي نسخة جديدة معناها هاش جديد، فالتثبيت بيتطلب نشرًا متعمدًا. المحطة دي بتحسب الهاش الحقيقي لملف وتقارنه بالوسم.',
    en: 'When your page loads a script from a CDN, that CDN becomes part of your trust boundary: if it is taken over or swaps the file, the code runs in your page with all your privileges. Subresource Integrity (SRI) fixes this by pinning the file to a hash: &lt;script src="…" integrity="sha384-…"&gt;. The browser computes the hash and compares; on a mismatch the file never executes. This stops silent modification, but it does not stop the original file from being malicious — that is the difference between content integrity and source trust. For updates, a new version means a new hash, so pinning forces a deliberate release. This station computes the real hash of a file and compares it with the tag.'
  },
  tryThis: { ar: '<b>جرّب:</b> غيّر بايت في الملف وشوف الهاش بيتغيّر والمتصفح بيرفض. بعدين شيل الـintegrity: نفس الملف المعدّل بيتنفذ عادي.', en: '<b>Try this:</b> change a byte in the file and watch the hash change and the browser refuse. Then remove the integrity attribute: the same modified file runs happily.' },
  schematic: false,
  source: { label: 'W3C Subresource Integrity; RFC 9110 §8.8 (digest fields)', url: 'https://www.w3.org/TR/SRI/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var ORIG = 'function pay(amount){ transfer(amount); }';
    var EVIL = 'function pay(amount){ transfer(amount); exfiltrate(cookie); }';
    var swapped = false, pinned = true;
    var pinnedHash = CR.b64url(CR.sha256(CR.utf8(ORIG)));

    var mV = api.metric({ label: { ar: 'قرار المتصفح', en: 'Browser' } });
    var mH = api.metric({ label: { ar: 'هاش الملف', en: 'File hash' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'الـCDN بدّل الملف', en: 'The CDN swapped the file' }, value: false,
      onLabel: { ar: 'معدّل', en: 'swapped' }, offLabel: { ar: 'أصلي', en: 'original' },
      onchange: function (v) { swapped = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'الوسم فيه integrity', en: 'Tag carries integrity' }, value: true,
      onLabel: { ar: 'مثبّت', en: 'pinned' }, offLabel: { ar: 'مفتوح', en: 'unpinned' },
      onchange: function (v) { pinned = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>اللي بيوقفه:</b> التعديل الصامت على الملف. اللي مايوقفوش: ملف خبيث من الأصل، أو سكربت inline في الصفحة نفسها — دول محتاجين CSP.',
      '<b>What it stops:</b> silent modification of the file. What it does not: a file that was malicious from the start, or inline script in your own page — those need CSP.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var content = swapped ? EVIL : ORIG;
      var hash = CR.b64url(CR.sha256(CR.utf8(content)));
      var ok = !pinned || hash === pinnedHash;
      CU.label(ctx, '<script src="https://cdn.example/app.js"', x, y, '#93a6c0', { size: 9 }); y += 15;
      CU.label(ctx, pinned ? '        integrity="sha256-' + pinnedHash.slice(0, 18) + '…">' : '        >', x, y, pinned ? '#9a8cf8' : '#ef6472', { size: 9 }); y += 20;
      CU.label(ctx, api.t('الملف اللي وصل: ', 'file that arrived: ') + content.slice(0, 44) + '…', x, y, swapped ? '#f7b23f' : '#cfd9ea', { size: 10 }); y += 18;
      CU.label(ctx, 'SHA-256 = ' + hash.slice(0, 26) + '…', x, y, '#37d6c2', { size: 9 }); y += 20;
      CU.label(ctx, ok ? api.t('✓ الهاش مطابق (أو مفيش تثبيت): الملف بيتنفذ', '✓ hash matches (or nothing is pinned): the file runs')
        : api.t('✗ الهاش مختلف: المتصفح بيرفض التنفيذ', '✗ hash differs: the browser refuses to execute'), x, y, ok ? '#5bd97a' : '#ef6472', { size: 11 }); y += 22;
      if (!ok) CU.label(ctx, api.t('مفيش كود غريب اشتغل — الرفض قبل التنفيذ.', 'no foreign code ran — the refusal happens before execution.'), x, y, '#8ea0bb', { size: 10 });
      mV.set(ok ? api.t('ينفّذ', 'runs') : api.t('يرفض', 'blocks'));
      mH.set(hash.slice(0, 10) + '…');
    }

    api.setTakeaway(api.t(
      'كل ملف بتجذبه من بره بقى جوّه حدودك. التثبيت بالهاش أرخص ضمانة: سطر واحد بيمنع تعديل صامت على الكود اللي بيشغّل صفحتك.',
      'Every file you pull from outside is inside your boundary. Pinning by hash is the cheapest guarantee: one attribute stops silent changes to the code that runs your page.'));
    draw();
    api.anim(function () { draw(); });
  }
});
