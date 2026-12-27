LAB.define({
  id: 'hybrid', num: 78, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 5v6a4 4 0 004 4h6"/><path d="M19 5v6a4 4 0 01-4 4H9"/><circle cx="12" cy="19" r="2"/></svg>',
  title: { ar: 'التبادل الهجين: كلاسيكي + كمي في مفتاح واحد', en: 'Hybrid exchange: classical + post-quantum in one key' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'سرّين مستقلين: DH كلاسيكي وLWE كمي. المفتاح النهائي = هاش على الاتنين. كسر واحد منهم مش كفاية.', en: 'Two independent secrets: classical DH and post-quantum LWE. The final key hashes both. Breaking one of them is not enough.' },
  fact: {
    ar: 'الهجين هو اللي بيتعمل فعليًا في TLS اليوم: X25519MLKEM768 في Chrome وFirefox. الفكرة: derive مفتاحين مستقلين — واحد من تبادل كلاسيكي (ECDH) وواحد من KEM كمي (ML-KEM) — وبعدين KDF على الاثنين. لو الكمبيوتر الكمي كسر ECDH بكرة، السرّ الكمي لسه سليم؛ ولو اتكشف ثغرة في ML-KEM، الـECDH لسه سليم. ده بيحمي من «اجمع النهارده وفكّ بكرة»: المهاجم اللي بيسجّل الترافيك النهارده مايقدرش يفكّه لما يجيله كمبيوتر كمي، لأن نص المفتاح جاي من مسألة مش قابلة للتسجيل. هنا الجزء الكلاسيكي DH حقيقي بأعداد كبيرة (mod 2²⁵⁵−19)، والجزء الكمي سرّ LWE من محطة 76 مباشرة (تصغير معلن: التغليف الحقيقي في ML-KEM بيشتق المفتاح من متجه مشترك مع تقريب، مش من s نفسه).',
    en: 'Hybrid is what TLS actually does today: X25519MLKEM768 in Chrome and Firefox. Derive two independent keys — one from a classical exchange (ECDH) and one from a post-quantum KEM (ML-KEM) — then run a KDF over both. If a quantum computer breaks ECDH tomorrow, the post-quantum secret still holds; if a flaw appears in ML-KEM, ECDH still holds. It defends against harvest-now-decrypt-later: an attacker recording traffic today cannot open it later with a quantum machine, because half the key comes from a problem that recording does not help with. Here the classical half is real big-integer DH (mod 2²⁵⁵−19) and the post-quantum half is the LWE secret from station 76 (a stated reduction: real ML-KEM derives its key from a shared vector with reconciliation, not from s itself).'
  },
  tryThis: { ar: '<b>جرّب:</b> اكسر الجزء الكلاسيكي وشوف المفتاح لسه سليم، بعدين اكسر الكمّي كمان وشوف المفتاح بيسقط. الهجين بيقف على آخر جزء سليم.', en: '<b>Try this:</b> break the classical half and the key still holds; break the post-quantum half too and the key falls. A hybrid stands on the last unbroken part.' },
  schematic: false,
  source: { label: 'NIST SP 800-56C; draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768)', url: 'https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var P = BigInt('57896044618658097711785492504343953926634992332820282019728792003956564819949'); // 2^255−19
    var G = 2n;
    var breakDH = false, breakPQ = false;

    var mState = api.metric({ label: { ar: 'حالة المفتاح', en: 'Key state' } });
    var mDH = api.metric({ label: { ar: 'الجزء الكلاسيكي', en: 'Classical part' } });
    var mPQ = api.metric({ label: { ar: 'الجزء الكمي', en: 'PQ part' } });

    function powm(b, e, m) { var r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
    function randBig() { var a = new Uint8Array(16); (self.crypto || window.crypto).getRandomValues(a); var v = 0n; for (var i = 0; i < 16; i++) v = (v << 8n) | BigInt(a[i]); return v; }
    // دمج مصفوفات بايتات في مصفوفة واحدة (CR.sha256 بياخد مصفوفة عادية مش Uint8Array)
    function cat() { var out = [], i, j, a; for (i = 0; i < arguments.length; i++) { a = arguments[i]; for (j = 0; j < a.length; j++) out.push(a[j]); } return out; }
    function hexBytes(v) { var s = v.toString(16); if (s.length % 2) s = '0' + s; return CR.utf8(s); }

    var a, b, A, B, dh, lwe, pqSecret, dhSecret, zeros;

    function rekey() {
      a = randBig(); b = randBig();
      A = powm(G, a, P); B = powm(G, b, P);
      dh = powp(); // سرّ مشترك حقيقي
      // جزء كمي: سرّ LWE مصغّر (نفس بناء محطة 76)
      var r = (function (s) { var x = (s >>> 0) || 1; return function () { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 4294967296; }; })(Date.now() % 99991);
      lwe = [];
      for (var i = 0; i < 4; i++) lwe.push(Math.floor(r() * 3) - 1);
      pqSecret = CR.sha256(CR.utf8('lwe:' + lwe.join(',')));
      zeros = []; for (var z = 0; z < 32; z++) zeros.push(0);
      draw();
    }
    function powp() { return powm(B, a, P); }

    function keyNow() {
      var d = breakDH ? zeros : hexBytes(dh);
      var q = breakPQ ? zeros : pqSecret;
      return CR.sha256(cat(CR.utf8('hybrid-v1|'), d, CR.utf8('|'), q));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'المهاجم كسر ECDH/DH', en: 'Attacker broke ECDH/DH' }, value: false,
      onLabel: { ar: 'مكسور', en: 'broken' }, offLabel: { ar: 'سليم', en: 'intact' },
      onchange: function (v) { breakDH = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'المهاجم كسر ML-KEM', en: 'Attacker broke ML-KEM' }, value: false,
      onLabel: { ar: 'مكسور', en: 'broken' }, offLabel: { ar: 'سليم', en: 'intact' },
      onchange: function (v) { breakPQ = v; draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'جلسة جديدة', en: 'New session' }, primary: true, onclick: rekey });
    CU.note(api.panel, api.t(
      '<b>ليه الاتنين؟</b> عشان مفيش حد واثق ١٠٠٪ في أي عائلة جديدة، ولا في المنحنيات الإهليلجية أمام الكم. الهجين بيخلي أقوى الاثنين هو الحد الأدنى.',
      '<b>Why both?</b> Nobody is fully sure of a new family, nor of elliptic curves against a quantum machine. Hybrid makes the stronger of the two the floor.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 34;
      var key = keyNow(), keyHex = CR.hex(key).slice(0, 32);
      CU.label(ctx, api.t('تبادل هجين: DH (كلاسيكي) + LWE (كمي) → KDF واحد', 'hybrid exchange: DH (classical) + LWE (post-quantum) → one KDF'), x, y, '#93a6c0', { size: 11 });
      y += 26;
      // صندوقان للسرّين
      var bw = (w - 2 * x - 20) / 2, bh = 84;
      function box(bx, by, title, sub, hexStr, broken, col) {
        ctx.fillStyle = broken ? 'rgba(239,100,114,0.10)' : 'rgba(55,214,194,0.08)';
        ctx.strokeStyle = broken ? '#ef6472' : col;
        ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.rect(bx, by, bw, bh); ctx.fill(); ctx.stroke();
        CU.label(ctx, title, bx + 10, by + 18, broken ? '#ef6472' : col, { size: 11 });
        CU.label(ctx, sub, bx + 10, by + 36, '#8ea0bb', { size: 9 });
        CU.label(ctx, broken ? api.t('سرّ مكشوف — صفر', 'secret exposed — zeroed') : hexStr, bx + 10, by + 58, broken ? '#ef6472' : '#cfd9ea', { size: 9 });
      }
      box(x, y, api.t('DH (mod 2^255-19)', 'DH (mod 2^255-19)'), api.t('A = g^a, B = g^b, سرّ = B^a', 'A = g^a, B = g^b, secret = B^a'), CR.hex(hexBytes(dh)).slice(0, 28) + '…', breakDH, '#37d6c2');
      box(x + bw + 20, y, api.t('ML-KEM مصغّر (محطة 76)', 'reduced ML-KEM (station 76)'), api.t('سرّ LWE: s صغير', 'LWE secret: small s'), CR.hex(pqSecret).slice(0, 28) + '…', breakPQ, '#9a8cf8');
      y += bh + 26;
      // سهم للـKDF
      var cx = x + bw + 10;
      ctx.strokeStyle = 'rgba(147,166,192,0.5)'; ctx.lineWidth = 1.4;
      ctx.beginPath(); ctx.moveTo(cx, y - 18); ctx.lineTo(cx, y - 4); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(cx - 4, y - 8); ctx.lineTo(cx, y - 4); ctx.lineTo(cx + 4, y - 8); ctx.stroke();
      CU.label(ctx, 'KDF = SHA-256("hybrid-v1" ‖ DH ‖ LWE)', x, y + 8, '#f7b23f', { size: 10 });
      y += 28;
      var broken = breakDH && breakPQ;
      CU.label(ctx, api.t('مفتاح الجلسة: ', 'session key: ') + keyHex + '…', x, y, broken ? '#ef6472' : '#5bd97a', { size: 11 });
      y += 22;
      CU.label(ctx, broken
        ? api.t('✗ الطرفان مكسوران: المفتاح بقى معروف للمهاجم.', '✗ both halves broken: the key is known to the attacker.')
        : (breakDH || breakPQ
          ? api.t('✓ جزء واحد مكسور، والمفتاح لسه سليم — الجزء التاني شايل الجلسة.', '✓ one half broken and the key still holds — the other half carries the session.')
          : api.t('✓ الجلسة محمية بالجزئين مع بعض.', '✓ the session is protected by both halves together.')), x, y, broken ? '#ef6472' : '#5bd97a', { size: 11 });
      mState.set(broken ? api.t('مكسور', 'broken') : (breakDH || breakPQ ? api.t('سليم (جزء واحد)', 'holds (one half)') : api.t('سليم', 'holds')));
      mDH.set(breakDH ? api.t('مكسور', 'broken') : api.t('سليم', 'intact'));
      mPQ.set(breakPQ ? api.t('مكسور', 'broken') : api.t('سليم', 'intact'));
    }

    api.setTakeaway(api.t(
      'الهجين مش حل وسط، ده تأمين مزدوج: المفتاح بيسقط بس لو الاثنين سقطوا. عشان كده TLS 1.3 النهارده بيعرض X25519MLKEM768 افتراضيًا.',
      'Hybrid is not a compromise, it is double insurance: the key falls only if both halves fall. That is why TLS 1.3 today offers X25519MLKEM768 by default.'));
    rekey();
    api.anim(function () { draw(); });
  }
});
