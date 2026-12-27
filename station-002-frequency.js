LAB.define({
  id: 'frequency', num: 2, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 20V10M9 20V5M14 20V13M19 20V8"/></svg>',
  title: { ar: 'تحليل التكرار: الشيفرة البديلة بتنهار', en: 'Frequency analysis breaks a substitution cipher' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'لو استبدلت كل حرف برمز عشوائي، الشيفرة أقوى من قيصر — لكن توزيع الحروف بيفضحها.', en: 'Replacing every letter with an arbitrary symbol beats Caesar, but the letter distribution gives it away.' },
  fact: {
    ar: 'في أي لغة، بعض الحروف بتتكرر أكتر من غيرها: في الإنجليزي E بحوالي 12.7% وT بـ 9.1%، وZ بـ 0.07% بس. الشيفرة البديلة بتحافظ على التوزيع ده بالظبط، فلو حسبت تكرار كل رمز في النص المشفّر وقارنته بتكرار الحروف في اللغة، تقدر ترجّع الخريطة كلها. الأداة اللي بتقيس ده اسمها معامل الارتباط أو مربع كاي (chi-square). في العربي الحكاية أصعب شوية لأن الحروف بتتكتب موصولة، لكن مبدأ التوزيع واحد.',
    en: 'Every language repeats some letters far more than others: in English E is about 12.7% and T 9.1%, while Z is 0.07%. A substitution cipher keeps that distribution exactly, so counting symbol frequencies in the ciphertext and matching them to the language recovers the mapping. The standard measure is the chi-square statistic. The same idea works in any alphabetic language.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «حلّ بالإحصاء» وشوف نسبة الحروف الصح. بعدين قصّر النص وشوف الدقة بتنزل — الإحصاء محتاج بيانات.',
    en: '<b>Try this:</b> press “Solve by frequency” and read the share of correct letters, then shorten the text and watch accuracy fall: statistics need data.'
  },
  schematic: true,
  source: { label: 'Letter frequency — English (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Letter_frequency' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    // تكرار الحروف في الإنجليزي (نسبة مئوية) — مصدره تحليل نصوص عامة
    var ENG = [8.17,1.49,2.78,4.25,12.70,2.23,2.02,6.09,6.97,0.15,0.77,4.03,2.41,6.75,7.51,1.93,0.10,5.99,6.33,9.06,2.76,0.98,2.36,0.15,1.97,0.07];
    var FULL = 'THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE SEVEN WIZARDS QUIETLY EXAMINE THREE ANCIENT STONE TABLETS AND DRINK STRONG COFFEE';
    var len = FULL.length;
    // مفتاح استبدال ثابت (permutation) عشان النتائج تبقى قابلة للتكرار
    var PERM = 'QWERTYUIOPASDFGHJKLZXCVBNM';
    function enc(s) { return s.toUpperCase().split('').map(function (c) { var i = AL.indexOf(c); return i < 0 ? c : PERM[i]; }).join(''); }

    var mN = api.metric({ label: { ar: 'حروف النص', en: 'Cipher letters' } });
    var mFit = api.metric({ label: { ar: 'أقرب تطابق', en: 'Best match' } });
    var mOk = api.metric({ label: { ar: 'حروف صح', en: 'Letters right' }, unit: '%' });

    var solved = null;
    api.ui.slider(api.panel, {
      label: { ar: 'طول النص', en: 'Text length' }, min: 40, max: FULL.length, step: 5, value: FULL.length,
      format: function (v) { return v + api.t(' حرف', ' chars'); }, oninput: function (v) { len = v; solved = null; draw(); }
    });
    CU.action(api.panel, api.t('حلّ بالإحصاء', 'Solve by frequency'), function () {
      var ct = enc(FULL.slice(0, len));
      // نعدّ تكرار كل رمز
      var cnt = {}, total = 0;
      for (var i = 0; i < ct.length; i++) { if (AL.indexOf(ct[i]) >= 0) { cnt[ct[i]] = (cnt[ct[i]] || 0) + 1; total++; } }
      var symbols = Object.keys(cnt).sort(function (a, b) { return cnt[b] - cnt[a]; });
      // نرتّب حروف اللغة تنازليًا بالتكرار ونطابقها بالترتيب
      var lang = AL.split('').map(function (c, i) { return { c: c, f: ENG[i] }; })
        .sort(function (a, b) { return b.f - a.f; }).map(function (x) { return x.c; });
      var map = {};
      symbols.forEach(function (sym, i) { map[sym] = lang[i]; });
      var plain = ct.split('').map(function (c) { return map[c] || c; }).join('');
      var right = 0, n = 0;
      var orig = FULL.slice(0, len);
      for (i = 0; i < orig.length; i++) { if (AL.indexOf(orig[i]) >= 0) { n++; if (plain[i] === orig[i]) right++; } }
      solved = { ct: ct, plain: plain, pct: Math.round(100 * right / Math.max(1, n)), map: map, symbols: symbols, cnt: cnt, total: total };
      draw();
    }, 'danger');
    CU.note(api.panel, api.t('<b>ملاحظة:</b> الحل ده إحصائي — بيغلط في الحروف القليلة (Q, Z, X) لكنه بيوصل غالبًا لأكتر من 80% من الحروف، والباقي بيتظبط بالعين.', '<b>Note:</b> this is a statistical solve. It misses rare letters (Q, Z, X) but usually recovers more than 80% of the text; a human fixes the rest by reading.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ct = enc(FULL.slice(0, len));
      var cnt = {}, total = 0, i;
      for (i = 0; i < ct.length; i++) if (AL.indexOf(ct[i]) >= 0) { cnt[ct[i]] = (cnt[ct[i]] || 0) + 1; total++; }

      // رسم أعمدة: تكرار الرموز في النص المشفّر (فوق) مقابل حروف اللغة (تحت)
      var gx = 30, gy = 52, gw = w - 60, gh = h * 0.34;
      var bw = gw / 26;
      for (i = 0; i < 26; i++) {
        var sym = AL[i], f = (cnt[sym] || 0) / Math.max(1, total);
        CU.bar(ctx, gx + i * bw + 1, gy + gh - f * gh * 1.7, bw - 3, f * gh * 1.7, 1, '#37d6c2', 'rgba(120,150,190,0.10)');
        CU.label(ctx, sym, gx + i * bw + bw / 2, gy + gh + 12, '#6b7f99', { align: 'center', size: 9, mono: true });
      }
      CU.label(ctx, api.t('تكرار الرموز في النص المشفّر', 'Symbol frequency in the ciphertext'), gx, gy - 8, '#93a6c0', { size: 10.5 });

      var gy2 = gy + gh + 34, gh2 = h * 0.22;
      for (i = 0; i < 26; i++) {
        var f2 = ENG[i] / 12.7;
        CU.bar(ctx, gx + i * bw + 1, gy2 + gh2 - f2 * gh2, bw - 3, f2 * gh2, 1, '#9a8cf8', 'rgba(120,150,190,0.10)');
        CU.label(ctx, AL[i], gx + i * bw + bw / 2, gy2 + gh2 + 12, '#6b7f99', { align: 'center', size: 9, mono: true });
      }
      CU.label(ctx, api.t('تكرار الحروف في الإنجليزي (E أعلى)', 'English letter frequency (E highest)'), gx, gy2 - 6, '#93a6c0', { size: 10.5 });

      // النص المشفّر ثم النص المستخرج
      var ty = gy2 + gh2 + 34;
      ctx.save();
      ctx.font = '10.5px ui-monospace,monospace';
      ctx.fillStyle = '#f7b23f'; ctx.textAlign = 'left';
      ctx.fillText(ct.slice(0, 60), gx, ty);
      if (solved) {
        ctx.fillStyle = '#5bd97a';
        ctx.fillText(solved.plain.slice(0, 60), gx, ty + 16);
      }
      ctx.restore();

      mN.set(String(total));
      mFit.set(solved ? solved.pct + '%' : '—');
      mOk.set(solved ? String(solved.pct) : '—', solved ? '%' : '');
      if (solved) mOk.tone(solved.pct > 70 ? '#5bd97a' : '#f7b23f');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الشيفرة البديلة أقوى من قيصر في عدد المفاتيح (26! ≈ 4×10²⁶) لكنها ضعيفة إحصائيًا. الشيفرة الحديثة بتخفي التوزيع تمامًا — ده اللي بيعمله AES.',
      '<b>Takeaway:</b> A substitution cipher has a far bigger keyspace than Caesar (26! ≈ 4×10²⁶) yet falls to statistics. A modern cipher hides the distribution completely; that is what AES does.'));
    api.anim(function () { draw(); });
    draw();
  }
});
