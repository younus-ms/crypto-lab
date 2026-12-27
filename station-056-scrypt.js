LAB.define({
  id: 'scrypt', num: 56, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10v4M11 10v4M15 10v4"/></svg>',
  title: { ar: 'scrypt: الذاكرة هي التكلفة', en: 'scrypt: memory is the cost' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'الخوارزمية بتشتري ذاكرة كبيرة لكل محاولة، فالـGPU ما يقدرش يشغّل آلاف المحاولات في نفس الوقت.', en: 'The algorithm buys a big block of memory per attempt, so a GPU cannot run thousands of attempts at once.' },
  fact: {
    ar: 'scrypt (RFC 7914) بياخد كلمة السر والمِلح، ويعمل N بلوك كل واحد 128·r بايت، ويخزّنهم كلهم في الذاكرة (V)، وبعدين يعمل N لفة قراءة عشوائية من V. المعامل N هو حجم الذاكرة: 128·r·N بايت. الفرق عن PBKDF2 إن التكلفة مش بس وقت — ذاكرة. رقاقة GPU عندها آلاف النوى بس ذاكرة محدودة، فكل محاولة محتاجة 134 ميجا (N=2¹⁷، r=8) بتخلّي التوازي مستحيل. Argon2 كمل على نفس الفكرة وزوّد مقاومة للـASIC.',
    en: 'scrypt (RFC 7914) takes the password and salt, builds N blocks of 128·r bytes each, keeps them all in memory (V), then makes N random reads back out of V. The parameter N is the memory size: 128·r·N bytes. The difference from PBKDF2 is that the cost is not only time but memory. A GPU has thousands of cores but limited memory, so needing 134 MB per attempt (N=2¹⁷, r=8) makes that parallelism impossible. Argon2 continued the idea and added ASIC resistance.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كبّر N وشوف الذاكرة والزمن الحقيقيين. الشاشة بتوضّح البلوكات وهي بتتملي في الذاكرة، وبعدين اللفات العشوائية وهي بتقفز بينهم.',
    en: '<b>Try this:</b> raise N and watch the real memory and time. The screen shows the blocks filling memory, then the random passes jumping between them.'
  },
  schematic: false,
  source: { label: 'RFC 7914 (scrypt); Percival 2009', url: 'https://www.rfc-editor.org/rfc/rfc7914' },

  init: function (api) {
    var st = api.stage({ ratio: 0.45 });
    var N = 256, r = 8, p = 1;
    var snap = null, timing = 0, jumps = [];

    var mMem = api.metric({ label: { ar: 'الذاكرة', en: 'Memory' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' } });
    var mPer = api.metric({ label: { ar: 'محاولات/ثانية على نواة واحدة', en: 'Attempts/s, one core' } });

    api.ui.slider(api.panel, {
      label: { ar: 'N (عدد البلوكات)', en: 'N (block count)' }, min: 4, max: 10, step: 1, value: 8,
      format: function (v) { return 'N = ' + Math.pow(2, v).toLocaleString('en-US') + ' (2^' + v + ')'; },
      oninput: function (v) { N = Math.pow(2, v); compute(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أعد الحساب', en: 'Recompute' }, primary: true, onclick: function () { compute(); }
    });
    CU.note(api.panel, api.t(
      '<b>الإعدادات الحقيقية:</b> N=2¹⁷، r=8، p=1 معناها 134 ميجابايت لكل محاولة. هنا N أصغر بكتير عشان الشاشة تفضل مستجيبة — الخوارزمية نفسها مش مبسّطة، بس المعامل.',
      '<b>Real settings:</b> N=2¹⁷, r=8, p=1 means 134 MB per attempt. Here N is much smaller so the screen stays responsive: the algorithm is not simplified, only the parameter.'));

    function compute() {
      var t0 = performance.now();
      var frames = [];
      var res = CR.scryptDemo(CR.utf8('correct horse'), CR.utf8('r4nd0m-salt-16b'), N, r, p, 32, function (i, total) {
        if (i % Math.max(1, Math.floor(total / 64)) === 0) frames.push(i);
      });
      timing = performance.now() - t0;
      snap = { dk: res.dk, bytes: 128 * r * N, frames: frames };
      jumps = [];
      var seed = res.dk[0] * 256 + res.dk[1];
      for (var k = 0; k < 24; k++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        jumps.push(seed % N);
      }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      if (!snap) return;

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('١) البلوكات وهي بتتملي في الذاكرة (V)', '1) blocks filling memory (V)'), x0, y, '#93a6c0', { size: 10 });
      y += 12;
      var cells = Math.min(N, 512), cols = Math.min(32, Math.ceil(Math.sqrt(cells * 2))), cw = 12, ch = 10;
      var filled = snap.frames.length / 64;
      for (var i = 0; i < cells; i++) {
        var cx = x0 + (i % cols) * cw, cy = y + Math.floor(i / cols) * ch;
        var frac = i / cells;
        ctx.fillStyle = frac <= filled ? '#37d6c2' : '#16203a';
        ctx.fillRect(cx, cy, cw - 2, ch - 2);
      }

      y += Math.ceil(cells / cols) * ch + 22;
      CU.label(ctx, api.t('٢) اللفات العشوائية: كل قفزة بتقرأ بلوك من مكان مختلف', '2) random passes: each jump reads a block elsewhere'), x0, y, '#93a6c0', { size: 10 });
      y += 12;
      var gw = Math.min(430, w - 60);
      CU.box(ctx, x0, y, gw, 54, '#070d18', '#1c2740', 6);
      jumps.slice(0, 18).forEach(function (j, idx) {
        var px = x0 + 10 + idx * ((gw - 20) / 18);
        var py = y + 44 - (j / N) * 34;
        ctx.fillStyle = '#f7b23f';
        ctx.beginPath(); ctx.arc(px, py, 2.4, 0, 6.284); ctx.fill();
        if (idx > 0) {
          var pj = jumps[idx - 1];
          var qx = x0 + 10 + (idx - 1) * ((gw - 20) / 18);
          var qy = y + 44 - (pj / N) * 34;
          ctx.strokeStyle = 'rgba(247,178,63,0.35)'; ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(qx, qy); ctx.lineTo(px, py); ctx.stroke();
        }
      });

      y += 76;
      CU.label(ctx, api.t('الذاكرة المطلوبة لكل محاولة: ' + (snap.bytes / 1024).toFixed(0) + ' كيلوبايت',
        'memory required per attempt: ' + (snap.bytes / 1024).toFixed(0) + ' KB'), x0, y, '#37d6c2', { size: 11 });
      CU.label(ctx, api.t('بنفس N الحقيقي (2¹⁷): ' + ((128 * 8 * 131072) / 1048576).toFixed(0) + ' ميجابايت × كل محاولة متوازية',
        'at the real N (2¹⁷): ' + ((128 * 8 * 131072) / 1048576).toFixed(0) + ' MB × every parallel attempt'), x0, y + 18, '#6b7f99', { size: 9.5 });
      CU.label(ctx, '\u202A' + CR.hex(snap.dk).slice(0, 40) + '…\u202C', x0, y + 40, '#5bd97a', { size: 9.5, mono: true });

      mMem.set(snap.bytes >= 1048576 ? (snap.bytes / 1048576).toFixed(2) + ' MB' : (snap.bytes / 1024).toFixed(0) + ' KB');
      mMem.tone('#37d6c2');
      mTime.set(timing.toFixed(0) + ' ms');
      mPer.set((1000 / Math.max(timing, 1)).toFixed(2));
      mPer.tone('#f7b23f');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل ما الذاكرة تكبر، المهاجم يقدر يشغّل محاولات أقل في نفس الوقت. ده اللي بيخلي كسر كلمات السر مكلف حتى مع GPU.',
      '<b>Takeaway:</b> the bigger the memory, the fewer attempts an attacker can run at once. That is what makes password cracking expensive even with a GPU.'));
    api.anim(function () { draw(); });
    compute();
  }
});
