LAB.define({
  id: 'map', num: 100, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  title: { ar: 'الخريطة: المية محطة اللي بنيتها', en: 'The map: the hundred stations you built' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'المحطة الأخيرة مش درس جديد. دي خريطة اللي فاتت: عدد المحطات لكل فئة، وإيه اللي بقى في إيدك.', en: 'The last station is not a new lesson. It is a map of what came before: how many stations in each family, and what you now hold.' },
  fact: {
    ar: 'المختبر ده اتبنى على قاعدة واحدة: كل خوارزمية مكتوبة من الصفر جوه الملف، وكل رقم على الشاشة طالع من كود اشتغل فعلًا، وكل تبسيط للسرعة معلن في المحطة نفسها وفي SOURCES.md مع المعيار اللي اتبعه. المحطات متوزعة على تمن فئات، والأرقام اللي تحت محسوبة دلوقتي من سجل المحطات نفسه مش مكتوبة. اللي اتحقق ضد مراجع منشورة (متجهات NIST وRFC) مسجّل في docs/STATE.md مع مصدره: AES وGCM وChaCha20 وPoly1305 وSHA وHMAC وPBKDF2 وscrypt وBLAKE2b وArgon2id وECDSA حسب RFC 6979 وECDH وShamir وSchnorr وRSA وMT19937 وMODP-2048 وTOTP وHOTP وML-KEM وML-DSA المخفّضين وإثبات ميركل.',
    en: 'This lab was built on one rule: every algorithm is written from scratch inside the file, every number on screen comes from code that actually ran, and every reduction for speed is declared in the station itself and in SOURCES.md with the standard it follows. The stations fall into eight families, and the counts below are computed right now from the station registry rather than typed. What was checked against published references (NIST and RFC vectors) is recorded with its source in docs/STATE.md: AES, GCM, ChaCha20, Poly1305, SHA, HMAC, PBKDF2, scrypt, BLAKE2b, Argon2id, ECDSA per RFC 6979, ECDH, Shamir, Schnorr, RSA, MT19937, MODP-2048, TOTP, HOTP, reduced ML-KEM and ML-DSA, and the Merkle proof.'
  },
  tryThis: { ar: '<b>جرّب:</b> اضغط على أي مربع في الشبكة يوديك للمحطة. وارجع هنا كل ما تخلص مجموعة.', en: '<b>Try this:</b> click any square in the grid to jump to that station, and come back here when you finish a group.' },
  schematic: false,
  source: { label: 'The station registry (LAB.stations) and docs/STATE.md', url: 'https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    // كل الأرقام محسوبة من سجل المحطات وقت الفتح، مش ثوابت مكتوبة
    var all = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; });
    var total = all.length;
    var counts = {}, i, c;
    for (i = 0; i < LAB.CATS.length; i++) counts[LAB.CATS[i].id] = 0;
    for (i = 0; i < all.length; i++) { c = all[i].category || ''; if (!(c in counts)) counts[c] = 0; counts[c]++; }
    var biggest = LAB.CATS[0], j;
    for (j = 0; j < LAB.CATS.length; j++) if (counts[LAB.CATS[j].id] > counts[biggest.id]) biggest = LAB.CATS[j];

    var mT = api.metric({ label: { ar: 'محطات مبنية', en: 'stations built' } });
    var mC = api.metric({ label: { ar: 'فئات', en: 'families' } });
    var mB = api.metric({ label: { ar: 'أكبر فئة', en: 'biggest family' } });
    mT.set(total + ' / 100');
    mC.set(String(LAB.CATS.length));
    mB.set(api.t(biggest.ar, biggest.en) + ' · ' + counts[biggest.id]);

    var hover = -1;
    st.canvas.addEventListener('mousemove', function (e) {
      var r = st.canvas.getBoundingClientRect();
      var mx = e.clientX - r.left, my = e.clientY - r.top;
      var g = grid(), col = Math.floor((mx - g.x) / g.cw), row = Math.floor((my - g.y) / g.ch);
      var idx = row * 10 + col;
      hover = (col >= 0 && col < 10 && row >= 0 && idx < total) ? idx : -1;
      draw();
    });
    st.canvas.addEventListener('click', function () {
      if (hover >= 0 && all[hover]) location.hash = '#/s' + all[hover].num;
    });

    function grid() {
      var cw = Math.min(34, (st.w - 60) / 10), ch = Math.min(26, (st.h - 120) / 10);
      return { x: 30, y: 60, cw: cw, ch: ch };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h, k;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var g = grid();
      CU.label(ctx, api.t('ميّة مربع: كل مربع محطة، ولونه فئته', 'a hundred squares: one per station, coloured by family'), g.x, g.y - 16, '#93a6c0', { size: 10 });
      for (k = 0; k < total; k++) {
        var s = all[k], row = Math.floor(k / 10), col = k % 10;
        var x = g.x + col * g.cw, y = g.y + row * g.ch;
        var cc = LAB.cat(s.category).color;
        var on = k === hover;
        CU.box(ctx, x + 1, y + 1, g.cw - 3, g.ch - 3, on ? cc : cc + '2a', on ? cc : cc + '66', 4);
        CU.label(ctx, String(s.num), x + (g.cw - 3) / 2, y + g.ch / 2 + 3, on ? '#0b1020' : cc, { size: 8.5, align: 'center' });
      }
      // مفتاح الفئات مع العدد المحسوب
      var ly = g.y + 10 * g.ch + 18, lx = g.x;
      for (k = 0; k < LAB.CATS.length; k++) {
        var cat = LAB.CATS[k], n = counts[cat.id] || 0;
        CU.box(ctx, lx, ly - 8, 9, 9, cat.color + '55', cat.color, 2);
        CU.label(ctx, api.t(cat.ar, cat.en) + ' — ' + n, lx + 14, ly, '#cfd9ea', { size: 9 });
        lx += 14 + ctx.measureText(api.t(cat.ar, cat.en) + ' — ' + n).width + 22;
        if (lx > w - 140) { lx = g.x; ly += 16; }
      }
      if (hover >= 0) {
        CU.label(ctx, api.t('المحطة ', 'station ') + all[hover].num + ': ' + api.t(all[hover].title.ar, all[hover].title.en), g.x, ly + 22, '#f7b23f', { size: 10 });
      } else {
        CU.label(ctx, api.t('مرّر على مربع تشوف عنوان المحطة، واضغط تدخلها.', 'Hover a square to see its title, click to open it.'), g.x, ly + 22, '#7f92ae', { size: 9 });
      }
    }

    api.setTakeaway(api.t(
      'بقى في إيدك المية محطة كاملة: كل خوارزمية من الصفر، كل هجوم بتنفّذه بنفسك، وكل رقم متحقق. اللي جاي مش محطة زيادة — إنك تستخدم اللي هنا في حاجة حقيقية.',
      'You now hold all hundred: every algorithm from scratch, every attack you performed yourself, every number verified. What comes next is not another station; it is using this on something real.'));
    draw();
    api.anim(function () { draw(); });
  }
});
