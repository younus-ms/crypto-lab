LAB.define({
  id: 'compression-leak', num: 65, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h10M4 17h6"/></svg>',
  title: { ar: 'الضغط قبل التشفير بيسرّب', en: 'Compressing before encrypting leaks' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'طول الرسالة المضغوطة بيقول للمهاجم إذا تخمينه صح — من غير ما يفك أي تشفير.', en: 'The length of the compressed message tells the attacker whether a guess was right, without breaking any encryption.' },
  fact: {
    ar: 'الضغط بيستبدل التكرار بإشارة قصيرة. لو المهاجم يقدر يحط نصه جنب السرّ قبل الضغط، التخمين الصح بيخلق تكرارًا أطول، والناتج بيقصّر. الطول بيتسرّب، والحرف بيبقى معروف من غير أي فك تشفير. ده CRIME (2012) على TLS وBREACH على HTTP. الحل: ما تضغطش بيانات مختلطة (سرّ + مدخل مستخدم).',
    en: 'Compression replaces repetition with a short reference. If the attacker can place their text next to the secret before compression, a correct guess creates a longer repetition and the output shrinks. Length leaks, and the character becomes known with no decryption. This is CRIME (2012) on TLS and BREACH on HTTP. The fix: never compress mixed data, a secret plus user input.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «ابحث عن الحرف» — المحطة بتضغط ٩٥ تخمينًا والأقصر بيكشف الحرف اللي بعد البادئة المعروفة.',
    en: '<b>Try this:</b> press “search the character”: 95 guesses are compressed and the shortest reveals the character after the known prefix.'
  },
  schematic: false,
  source: { label: 'Rizzo & Duong, CRIME (2012); Gluck, Harris & Prado, BREACH (2013)', url: 'https://www.isecpartners.com/media/106031/ssl_attacks_slide.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var SECRET = 'session=7f3a91c2';
    var known = 'ses', found = null, sizes = null, bestLen = 0, worstLen = 0;

    var mBest = api.metric({ label: { ar: 'الحرف المكشوف', en: 'Character found' } });
    var mSize = api.metric({ label: { ar: 'طول الأقصر', en: 'Shortest' } });
    var mBase = api.metric({ label: { ar: 'طول الأطول', en: 'Longest' } });

    // LZ77 صغير: كل تطابق ٣ بايت أو أكتر بيتحوّل لمرجع
    function lz77Length(bytes) {
      var out = 0, i = 0;
      while (i < bytes.length) {
        var best = 0;
        for (var j = 0; j < i; j++) {
          var len = 0;
          while (i + len < bytes.length && bytes[j + len] === bytes[i + len]) len++;
          if (len > best) best = len;
        }
        if (best >= 3) { out += 3; i += best; } else { out += 1; i += 1; }
      }
      return out;
    }

    api.ui.button(api.panel, { label: { ar: 'ابحث عن الحرف', en: 'Search the character' }, primary: true, onclick: function () { search(); } });
    CU.note(api.panel, api.t(
      '<b>تبسيط معلن:</b> الضاغط هنا LZ77 صغير مكتوب في الملف، مش DEFLATE. المنطق واحد: التكرار بيقصّر الناتج، والتخمين الصح بيصنع تكرارًا مع السرّ.',
      '<b>Declared reduction:</b> the compressor is a small LZ77 in this file, not DEFLATE. The mechanism is the same: repetition shortens the output and a correct guess repeats the secret.'));

    function search() {
      sizes = [];
      var best = 0, lo = 1e9, hi = 0;
      for (var b = 32; b < 127; b++) {
        var probe = known + String.fromCharCode(b) + SECRET;
        var n = lz77Length(CR.utf8(probe));
        sizes.push({ ch: b, n: n });
        if (n < lo) { lo = n; best = b; }
        if (n > hi) hi = n;
      }
      found = best; bestLen = lo; worstLen = hi;
      known = known + String.fromCharCode(best);
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('المُدخل اللي بيتضغط = تخمين المهاجم + السرّ', 'input compressed = attacker guess + secret'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + known + '?' + SECRET + '\u202C', x + 6, y + 20, '#f7b23f', { size: 9.5, mono: true });

      y += 52;
      if (sizes) {
        var vals = sizes.map(function (o) { return o.n; });
        var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals);
        CU.label(ctx, api.t('طول الناتج لكل تخمين', 'output length for each guess'), x, y, '#93a6c0', { size: 10 });
        y += 10;
        var gw = Math.min(430, w - 60), gh = 74;
        CU.box(ctx, x, y, gw, gh, '#070d18', '#1c2740', 6);
        sizes.forEach(function (o, i) {
          var px = x + 8 + (i / sizes.length) * (gw - 16);
          var bh = Math.max(1, ((o.n - lo + 1) / (hi - lo + 1)) * (gh - 14));
          ctx.fillStyle = o.ch === found ? '#ef6472' : 'rgba(55,214,194,0.35)';
          ctx.fillRect(px, y + gh - 6 - bh, Math.max(1, (gw - 16) / sizes.length - 0.6), bh);
        });
        y += gh + 22;
        CU.label(ctx, api.t('الأقصر عند «' + String.fromCharCode(found) + '» — البادئة المعروفة بقت: ' + known,
          'shortest at “' + String.fromCharCode(found) + '” — known prefix is now: ' + known), x, y, '#ef6472', { size: 10 });
        y += 22;
        CU.label(ctx, api.t('مفيش فك تشفير: الطول لوحده كفاية — ' + lo + ' بايت مقابل ' + hi,
          'no decryption: length alone is enough — ' + lo + ' bytes against ' + hi), x, y, '#6b7f99', { size: 9.5 });
      } else {
        CU.label(ctx, api.t('لسه مفيش بحث', 'no search yet'), x + 6, y, '#6b7f99', { size: 10 });
      }

      mBest.set(found === null ? '-' : String.fromCharCode(found));
      mBest.tone('#ef6472');
      mSize.set(sizes ? bestLen + ' B' : '-');
      mBase.set(sizes ? worstLen + ' B' : '-');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير بيحمي المحتوى مش الطول. لو الطول بيتغيّر بسبب مدخل المهاجم، السرّ بيتسرّب حرف ورا حرف.',
      '<b>Takeaway:</b> encryption protects content, not length. If length changes with attacker input, the secret leaks character by character.'));
    api.anim(function () { draw(); });
    search();
  }
});
