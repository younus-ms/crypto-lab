LAB.define({
  id: 'shared-prime', num: 62, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="7" cy="8" r="3"/><circle cx="17" cy="8" r="3"/><circle cx="12" cy="17" r="3"/><path d="M9 10l2 4M15 10l-2 4M10 8h4"/></svg>',
  title: { ar: 'عامل مشترك: مفتاحان بيتكسرا مع بعض', en: 'A shared factor breaks two keys at once' },
  subtitle: { ar: 'العشوائية والـnonce', en: 'Randomness & nonces' },
  card: { ar: 'لو مولّد ضعيف كرّر عددًا أوليًا بين مفتاحين، قسمة واحدة على القاسم المشترك بتكسر الاتنين.', en: 'If a weak generator repeated one prime across two keys, a single GCD breaks both.' },
  fact: {
    ar: 'مفتاح RSA = p·q. لو مفتاحين اتولّدوا بمولّد ضعيف وشاركوا نفس p، فإن gcd(n₁, n₂) = p مباشرة — والقسمة بتطلّع q للمفتاحين. مفيش تحليل، ولا وقت، ولا قوة حسابية: عملية واحدة. ده اللي حصل فعليًا سنة ٢٠١٢ لما فحص فريق Lenstra وHeninger ملايين المفاتيح العامة على الإنترنت ولقوا آلاف المفاتيح بتشارك عوامل — بسبب مولّدات بذورها ضعيفة على أجهزة مدمجة. الحل: مصدر عشوائية حقيقي لكل مفتاح، وفحص gcd عند بناء المفتاح نفسه.',
    en: 'An RSA key is p·q. If two keys were made by a weak generator and share the same p, then gcd(n₁, n₂) = p directly, and division gives q for both. No factoring, no time, no compute: one operation. This is exactly what happened in 2012 when Lenstra, Heninger and their team scanned millions of public keys on the internet and found thousands sharing factors, because of weakly seeded generators on embedded devices. The fix: a real entropy source per key, and a gcd check at key generation time.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «ولّد ٤٠ مفتاحًا» بمولّد ضعيف، بعدين «ابحث عن العوامل المشتركة». شوف كام مفتاح اتكسر، وكام عملية قسمة اتكلفت.',
    en: '<b>Try this:</b> generate 40 keys with a weak generator, then “look for shared factors”. See how many keys broke and how few divisions it took.'
  },
  schematic: false,
  source: { label: 'Lenstra et al., Ron was wrong, Whit is right (2012); Heninger et al., USENIX Security 2012', url: 'https://eprint.iacr.org/2012/064' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var keys = [], broken = {}, ops = 0, example = null;

    var mKeys = api.metric({ label: { ar: 'مفاتيح', en: 'Keys' } });
    var mBroken = api.metric({ label: { ar: 'اتكسرت', en: 'Broken' } });
    var mOps = api.metric({ label: { ar: 'عمليات قسمة', en: 'GCD calls' } });

    api.ui.button(api.panel, { label: { ar: '١) ولّد ٤٠ مفتاحًا (مولّد ضعيف)', en: '1) generate 40 keys (weak generator)' }, primary: true, onclick: function () { gen(); } });
    api.ui.button(api.panel, { label: { ar: '٢) ابحث عن العوامل المشتركة', en: '2) look for shared factors' }, onclick: function () { attack(); } });
    CU.note(api.panel, api.t(
      '<b>ليه ضعيف؟</b> المولّد هنا بياخد أعداده الأولية من مخزون صغير (٦٠ عددًا) — نفس اللي بيحصل لما جهاز مدمج يبذر مولّده مرة واحدة وقت التصنيع. المخزون الصغير بيخلّي التكرار محتمل جدًا.',
      '<b>Why weak?</b> This generator draws its primes from a small pool (60 primes), which is what happens when an embedded device seeds its generator once at manufacture. A small pool makes repeats very likely.'));

    function makePool(n) {
      var pool = [], x = 123456789;
      function isPrime(v) {
        if (v % 2 === 0) return false;
        for (var d = 3; d * d <= v; d += 2) if (v % d === 0) return false;
        return true;
      }
      while (pool.length < n) {
        x = (Math.imul(1664525, x) + 1013904223) >>> 0;
        var cand = (x | 1) >>> 0;
        if (cand > 2000000000 && isPrime(cand)) pool.push(cand);
      }
      return pool;
    }
    var POOL = makePool(60);

    function gen() {
      keys = []; broken = {}; ops = 0; example = null;
      var x = 987654321, guard = 0;
      while (keys.length < 40 && guard++ < 500) {
        x = (Math.imul(1664525, x) + 1013904223) >>> 0;
        var p = BigInt(POOL[x % POOL.length]);
        x = (Math.imul(1664525, x) + 1013904223) >>> 0;
        var q = BigInt(POOL[x % POOL.length]);
        if (p === q) continue;
        keys.push({ n: p * q, p: p, q: q, e: 65537n });
      }
      draw();
    }

    function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a; }

    function attack() {
      ops = 0; broken = {}; example = null;
      for (var i = 0; i < keys.length; i++) {
        for (var j = i + 1; j < keys.length; j++) {
          ops++;
          var g = gcd(keys[i].n, keys[j].n);
          if (g > 1n) {
            broken[i] = true; broken[j] = true;
            if (!example) example = { g: g, other: keys[i].n / g, i: i, j: j };
          }
        }
      }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('المفاتيح العامة (كل مربع = مفتاح)', 'public keys (each square is one key)'), x, y, '#93a6c0', { size: 10 });
      y += 12;
      var cols = 20;
      for (var i = 0; i < keys.length; i++) {
        var px = x + (i % cols) * 17, py = y + Math.floor(i / cols) * 17;
        ctx.fillStyle = broken[i] ? '#ef6472' : '#37d6c2';
        ctx.fillRect(px, py, 13, 13);
      }

      y += Math.ceil(Math.max(keys.length, 20) / cols) * 17 + 26;
      if (example) {
        CU.label(ctx, api.t('مفتاح رقم ' + (example.i + 1) + ' ومفتاح رقم ' + (example.j + 1), 'key ' + (example.i + 1) + ' and key ' + (example.j + 1)), x, y, '#93a6c0', { size: 10 });
        CU.label(ctx, 'gcd(n1, n2) = ' + String(example.g), x + 6, y + 20, '#ef6472', { size: 10, mono: true });
        CU.label(ctx, api.t('والباقي: ' + String(example.other) + ' — المفتاحان اتكسرا', 'and the cofactor: ' + String(example.other) + ' — both keys broke'), x + 6, y + 38, '#ef6472', { size: 10 });
        CU.label(ctx, api.t('مفيش تحليل أعداد: قسمة واحدة على القاسم المشترك', 'no factoring at all: one gcd on the shared factor'), x + 6, y + 58, '#6b7f99', { size: 9.5 });
      } else {
        CU.label(ctx, api.t('ولّد المفاتيح ثم ابحث', 'generate keys, then search'), x + 6, y, '#6b7f99', { size: 10 });
      }

      mKeys.set(String(keys.length));
      mBroken.set(String(Object.keys(broken).length));
      mBroken.tone(Object.keys(broken).length ? '#ef6472' : '#5bd97a');
      mOps.set(ops ? ops.toLocaleString('en-US') : '-');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> عشوائية ضعيفة في توليد المفاتيح مش بتضعّف مفتاحًا واحدًا — بتضعّف كل مفتاح ولّدته. القاسم المشترك بين مفتاحين بيكسرهما الاتنين.',
      '<b>Takeaway:</b> weak randomness in key generation does not weaken one key, it weakens every key produced. A shared factor between two keys breaks both.'));
    api.anim(function () { draw(); });
    gen();
  }
});
