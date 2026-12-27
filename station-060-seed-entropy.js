LAB.define({
  id: 'seed-entropy', num: 60, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 12l4-3"/><path d="M12 4v1.5M20 12h-1.5M12 20v-1.5M4 12h1.5"/></svg>',
  title: { ar: 'بذرة ٣٢ بت = مفتاح مكشوف', en: 'A 32-bit seed is an exposed key' },
  subtitle: { ar: 'العشوائية والـnonce', en: 'Randomness & nonces' },
  card: { ar: 'لو المفتاح اتولّد من بذرة صغيرة، المهاجم يجرب كل البذور — والمساحة كلها بتخلص في دقايق.', en: 'If a key came from a small seed, the attacker tries every seed, and the whole space falls in minutes.' },
  fact: {
    ar: 'بذرة ٣٢ بت = 4,294,967,296 احتمال. على جهاز واحد بمعدل ٥٠ مليون محاولة في الثانية ده ٨٦ ثانية. عشان كده أي مولّد بيتبذر بالوقت (ثانية أو مللي ثانية) مكشوف: المهاجم يعرف وقت إنشاء المفتاح تقريبًا ويجرّب نافذة صغيرة حوليه. البذور لازم تيجي من مصدر عشوائية حقيقي (getrandom، ١٢٨ بت على الأقل) — والفرق بين ٣٢ بت و١٢٨ بت هو الفرق بين دقيقة وعمر الكون.',
    en: 'A 32-bit seed is 4,294,967,296 possibilities. On one machine at 50 million tries per second that is 86 seconds. That is why any generator seeded from the clock (seconds or milliseconds) is exposed: the attacker knows roughly when the key was made and tries a small window around it. Seeds must come from a real entropy source (getrandom, at least 128 bits). The difference between 32 and 128 bits is the difference between a minute and the age of the universe.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «ابحث عن البذرة» — المحطة بتجرّب نافذة مليون بذرة حوالين وقت إنشاء المفتاح وتلاقيه. بعدين شوف الجدول: نفس الهجوم على ١٢٨ بت.',
    en: '<b>Try this:</b> press “search the seed”: the station tries a one-million seed window around the key’s creation time and finds it. Then look at the table: the same attack against 128 bits.'
  },
  schematic: false,
  source: { label: 'RFC 4086 §2 (seed entropy); NIST SP 800-90A Rev.1 §8.6 (entropy input)', url: 'https://www.rfc-editor.org/rfc/rfc4086' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var SECRET = 1700000000;           // البذرة الحقيقية: ثانية يونكس
    var WINDOW = 500000;               // نافذة المهاجم: ±٥٠٠ ألف بذرة
    var found = null, tries = 0, ms = 0;

    var mFound = api.metric({ label: { ar: 'البذرة', en: 'Seed' } });
    var mTries = api.metric({ label: { ar: 'محاولات', en: 'Attempts' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' } });

    api.ui.button(api.panel, { label: { ar: 'ابحث عن البذرة', en: 'Search the seed' }, primary: true, onclick: function () { search(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر', en: 'Reset' }, onclick: function () { found = null; tries = 0; ms = 0; draw(); } });
    CU.note(api.panel, api.t(
      '<b>الواقع:</b> المولّد هنا LCG بسيط عشان البحث يخلص على الشاشة. الهجوم نفسه شغّال على أي مولّد ببذرة ٣٢ بت — بما فيها مولّدات بذورها الوقت.',
      '<b>In reality:</b> the generator here is a plain LCG so the search finishes on screen. The attack works against any 32-bit-seeded generator, including clock-seeded ones.'));

    function keyFrom(seed) {
      var x = seed >>> 0, a = 1664525, c = 1013904223;
      for (var i = 0; i < 4; i++) x = (a * x + c) % 4294967296;
      return x >>> 0;
    }
    var TARGET = keyFrom(SECRET);

    function search() {
      var t0 = performance.now();
      found = null; tries = 0;
      for (var s = SECRET - WINDOW; s <= SECRET + WINDOW; s++) {
        tries++;
        if (keyFrom(s) === TARGET) { found = s; break; }
      }
      ms = performance.now() - t0;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('المفتاح المسرّب (٣٢ بت)', 'the leaked key (32 bits)'), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, [(TARGET >>> 24) & 255, (TARGET >>> 16) & 255, (TARGET >>> 8) & 255, TARGET & 255], { cw: 26, ch: 18, cols: 4, size: 9, color: '#f7b23f' });

      y += 54;
      CU.label(ctx, api.t('مساحة البحث', 'search space'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, api.t('\u202A2^32 = 4,294,967,296\u202C — كل البذور الممكنة', '\u202A2^32 = 4,294,967,296\u202C — every possible seed'), x + 6, y + 18, '#6b7f99', { size: 9.5 });
      CU.label(ctx, api.t('النافذة اللي المهاجم بيجرّبها: ' + (2 * WINDOW).toLocaleString('en-US') + ' بذرة حوالين وقت الإنشاء',
        'the window the attacker tries: ' + (2 * WINDOW).toLocaleString('en-US') + ' seeds around creation time'), x + 6, y + 36, '#6b7f99', { size: 9.5 });

      y += 62;
      if (found !== null) {
        CU.box(ctx, x, y, Math.min(430, w - 60), 30, '#ef647218', '#ef647255', 7);
        CU.label(ctx, api.t('✓ البذرة اتلقت: ' + found + ' — المفتاح بقى معروف', '✓ seed found: ' + found + ' — the key is now known'), x + 14, y + 20, '#ef6472', { size: 10.5 });
        y += 44;
      } else {
        CU.label(ctx, api.t('لسه مفيش بحث', 'no search yet'), x + 6, y, '#6b7f99', { size: 10 });
        y += 26;
      }

      CU.label(ctx, api.t('نفس الهجوم على مساحات أكبر', 'the same attack against bigger spaces'), x, y, '#93a6c0', { size: 10 });
      y += 8;
      var rows = [
        ['32-bit', '4.3B', api.t('دقايق', 'minutes')],
        ['64-bit', '1.8e19', api.t('سنين بملايين الأجهزة', 'years across millions of machines')],
        ['128-bit', '3.4e38', api.t('أطول من عمر الكون', 'longer than the age of the universe')]
      ];
      rows.forEach(function (r, i) {
        var col = i === 0 ? '#ef6472' : (i === 1 ? '#f7b23f' : '#5bd97a');
        CU.label(ctx, r[0], x + 6, y + 24 + i * 18, col, { size: 9.5 });
        CU.label(ctx, r[1], x + 70, y + 24 + i * 18, '#93a6c0', { size: 9.5 });
        CU.label(ctx, r[2], x + 210, y + 24 + i * 18, col, { size: 9.5 });
      });

      mFound.set(found === null ? '—' : String(found));
      mFound.tone(found === null ? '#6b7f99' : '#ef6472');
      mTries.set(tries ? tries.toLocaleString('en-US') : '—');
      mTime.set(ms ? ms.toFixed(0) + ' ms' : '—');
      mTime.tone('#37d6c2');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> قوة المفتاح مش في طوله بس — في حجم المساحة اللي اتولّد منها. بذرة صغيرة بتختصر المفتاح الطويل لمساحة صغيرة.',
      '<b>Takeaway:</b> a key’s strength is not only its length but the size of the space it was drawn from. A small seed collapses a long key into a small space.'));
    api.anim(function () { draw(); });
    draw();
  }
});
