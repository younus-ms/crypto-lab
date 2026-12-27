LAB.define({
  id: 'entropy', num: 96, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18l4-6 4 3 4-9 4 6"/><circle cx="20" cy="6" r="1.6"/></svg>',
  title: { ar: 'خلط العشوائية: مصدر واحد سليم بيكفي', en: 'Mixing entropy: one healthy source is enough' },
  subtitle: { ar: 'العشوائية', en: 'Randomness' },
  card: { ar: 'المولّد بيجمع من مصادر مختلفة ويخلطها بهاش. لو مصدر اتكشف أو بقى متوقع، الباقي بيحمي المخرجات — بشرط إنه فيه بتات كفاية.', en: 'A generator gathers several sources and mixes them with a hash. If one source leaks or becomes predictable, the rest still protect the output — provided it has enough bits.' },
  fact: {
    ar: 'مولّد عشوائي آمن بيجمع من مصادر: ضجيج العتاد، توقيت المقاطعات، حركة القرص، شبكة. الخلط عادة بهاش: pool′ = SHA-256(pool ‖ source). الخاصية المهمة: لو مصدر واحد على الأقل فيه بتات غير معروفة للمهاجم، المخرجات غير معروفة — لأن الهاش بيدمر أي بنية، والمهاجم لازم يجرّب كل احتمالات المصدر المجهول. عشان كده فشل Debian سنة 2008 كان كارثة: المولّد بقى بياخد PID بس، والمساحة صغيرة، فاتولّدت مفاتيح مكررة على مستوى العالم. المحطة دي بتخلط مصادر حقيقية بهاش SHA-256 وتخلي المهاجم يجرّب استرجاع المصدر المجهول بالقوة، وتوضّح إن الفرق بين بايت و١٦ بايت هو الفرق بين 2⁸ و2¹²⁸.',
    en: 'A secure random generator gathers several sources: hardware noise, interrupt timing, disk activity, network. Mixing is usually by hash: pool′ = SHA-256(pool ‖ source). The key property: if at least one source holds bits the attacker does not know, the output is unknown — the hash destroys structure, so the attacker must try every possibility of the unknown source. That is why the 2008 Debian failure was a disaster: the generator ended up seeded from the PID alone, the space was tiny, and duplicate keys appeared worldwide. This station mixes real sources with SHA-256, lets the attacker brute-force the unknown source, and shows the difference between one byte and sixteen: 2⁸ against 2¹²⁸.'
  },
  tryThis: { ar: '<b>جرّب:</b> خلي المصدر المجهول بايت واحد وشوف المهاجم بيسترجعه. بعدين خليه ١٦ بايت: نفس المهاجم، ومساحة مستحيلة.', en: '<b>Try this:</b> make the unknown source one byte and watch the attacker recover it. Then make it sixteen bytes: the same attacker, an impossible space.' },
  schematic: false,
  source: { label: 'NIST SP 800-90B (entropy sources); Debian OpenSSL CVE-2008-0166', url: 'https://csrc.nist.gov/pubs/sp/800/90/b/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var shortSrc = false, pool = null, attack = null;
    var mBits = api.metric({ label: { ar: 'بتات مجهولة', en: 'Unknown bits' } });
    var mTries = api.metric({ label: { ar: 'محاولات المهاجم', en: 'Attacker tries' } });
    var mState = api.metric({ label: { ar: 'النتيجة', en: 'Result' } });

    function hex(b, n) { return CR.hex(b).slice(0, n || 20); }
    // المصادر: تلاتة معروفة للمهاجم وواحد مجهول
    function sources() {
      return [
        CR.utf8('hw-noise:' + (Date.now() % 9973)),
        CR.utf8('irq-timing:' + (Date.now() % 7919)),
        CR.utf8('disk:' + Math.floor(Math.random() * 1e6)),
        shortSrc ? CR.utf8('net:' + Math.floor(Math.random() * 256))
                 : CR.sha256(CR.utf8('net:' + Math.random() + Date.now()))
      ];
    }
    function mix(list) { var p = CR.sha256(CR.utf8('pool')); for (var i = 0; i < list.length; i++) p = CR.sha256(p.concat(list[i])); return p; }
    function run() {
      var srcs = sources();
      pool = mix(srcs);
      // المهاجم بيعرف التلاتة الأولى ويجرّب المصدر المجهول
      var guessable = shortSrc ? 256 : 0;
      attack = { tried: 0, hit: false, space: guessable };
      if (shortSrc) {
        var known = mix([srcs[0], srcs[1], srcs[2], CR.utf8('net:' + 0)]); // نقطة بداية (مش الحل)
        for (var g = 0; g < 256; g++) {
          var cand = mix([srcs[0], srcs[1], srcs[2], CR.utf8('net:' + g)]);
          attack.tried++;
          if (hex(cand) === hex(pool)) { attack.hit = true; break; }
        }
      }
      draw();
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'المصدر المجهول: بايت واحد', en: 'Unknown source: one byte' }, value: false,
      onLabel: { ar: 'بايت (2⁸)', en: '1 byte (2^8)' }, offLabel: { ar: '١٦ بايت (2¹²⁸)', en: '16 bytes (2^128)' },
      onchange: function (v) { shortSrc = v; run(); }
    });
    api.ui.button(api.panel, { label: { ar: 'اخلط من جديد', en: 'Mix again' }, primary: true, onclick: run });
    CU.note(api.panel, api.t(
      '<b>الدرس:</b> الهاش بيمنع التنبؤ، بس مايخلقش عشوائية من العدم. لو كل المصادر معروفة أو صغيرة، المخرج معروف — ده بالظبط اللي حصل في Debian 2008.',
      '<b>The lesson:</b> a hash stops prediction but does not create randomness from nothing. If every source is known or tiny, the output is known — exactly what happened in Debian 2008.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      CU.label(ctx, api.t('المصادر: عتاد · مقاطعات · قرص · شبكة', 'sources: hardware · interrupts · disk · network'), x, y, '#93a6c0', { size: 10 }); y += 20;
      CU.label(ctx, api.t('المصدر المجهول: ', 'unknown source: ') + (shortSrc ? api.t('بايت واحد (256 احتمال)', 'one byte (256 options)') : api.t('16 بايت (2^128)', '16 bytes (2^128)')), x, y, shortSrc ? '#ef6472' : '#5bd97a', { size: 10 }); y += 20;
      CU.label(ctx, api.t('الخلط: pool = SHA-256(pool ‖ source) لكل مصدر', 'mixing: pool = SHA-256(pool ‖ source) per source'), x, y, '#5d708c', { size: 9 }); y += 20;
      CU.label(ctx, api.t('المخرج: ', 'output: ') + hex(pool, 28) + '…', x, y, '#37d6c2', { size: 10 }); y += 22;
      CU.label(ctx, shortSrc
        ? (attack && attack.hit ? api.t('✗ المهاجم استرجع المخرج بعد ' + attack.tried + ' محاولة (الفضاء 256).', '✗ the attacker recovered the output after ' + attack.tried + ' tries (space 256).')
          : api.t('المهاجم جرّب ' + (attack ? attack.tried : 0) + ' من 256 — الفضاء صغير، الاسترجاع مسألة وقت.', 'the attacker tried ' + (attack ? attack.tried : 0) + ' of 256 — the space is small, recovery is a matter of time.'))
        : api.t('✓ المهاجم محتاج 2¹²⁸ محاولة: مستحيل عمليًا، حتى لو التلاتة التانية معروفة.', '✓ the attacker needs 2^128 tries: impossible in practice, even with the other three known.'),
        x, y, shortSrc ? '#ef6472' : '#5bd97a', { size: 11 });
      mBits.set(shortSrc ? '8' : '128');
      mTries.set(shortSrc ? (attack ? String(attack.tried) : '0') : '2^128');
      mState.set(shortSrc ? api.t('مكشوف', 'exposed') : api.t('سليم', 'safe'));
    }

    api.setTakeaway(api.t(
      'الخلط بيحميك من مصدر واحد تعبان، بشرط وجود مصدر واحد كويس وكبير. والاختبار الحقيقي مش «فيه هاش»، الاختبار «كام بت غير معروفة للمهاجم».',
      'Mixing protects you from one bad source, provided one good, large source exists. The real test is not "there is a hash", it is "how many bits does the attacker not know".'));
    run();
    api.anim(function () { draw(); });
  }
});
