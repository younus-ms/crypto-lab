LAB.define({
  id: 'noncereuse', num: 87, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h9a4 4 0 010 8H4"/><path d="M16 15l4 4-4 4"/></svg>',
  title: { ar: 'إعادة استخدام nonce: تشفيران بنفس التدفق', en: 'Nonce reuse: two ciphertexts on one keystream' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'نفس المفتاح ونفس الـnonce = نفس تدفق البتات. اطرح التشفيرين من بعض يطلع فرق النصين، ومن نص معروف تطلع الرسالة التانية.', en: 'Same key, same nonce, same keystream. XOR the two ciphertexts and you get the XOR of the plaintexts; with one known message the other falls out.' },
  fact: {
    ar: 'AES-GCM وAES-CTR بيولّدوا تدفقًا من (المفتاح، nonce) وبيضربوه في النص. لو اتكرر الزوج، التدفق بيتكرر: C₁⊕C₂ = P₁⊕P₂ بالضبط، فالتشفير بقى استبدالًا بسيطًا بلا مفتاح. ومع نص معروف (زي «TRANSFER» في تحويل بنكي) الرسالة التانية بتطلع كاملة. في GCM الخسارة أكبر: نفس الـnonce مع نفس المفتاح بيكسر مفتاح المصادقة H وبيسمح بتزوير الوسوم. عشان كده GCM بيحدد حدًا لعدد الرسائل لكل مفتاح، والعداد بيتقدم ولا بيرجع. المحطة دي بتنفّذ AES-CTR حقيقي (نفس نواة GCM) وبتعيد استخدام الـnonce.',
    en: 'AES-GCM and AES-CTR derive a keystream from (key, nonce) and XOR it into the plaintext. Repeat the pair and the keystream repeats: C₁⊕C₂ = P₁⊕P₂ exactly, turning encryption into a keyless substitution. With a known message (a bank transfer starting with "TRANSFER") the other one falls out in full. In GCM the loss is worse: the same nonce under the same key breaks the authentication key H and allows tag forgery. That is why GCM bounds the number of messages per key and why the counter only moves forward. This station runs real AES-CTR (the same core GCM uses) with a repeated nonce.'
  },
  tryThis: { ar: '<b>جرّب:</b> خد التشفيرين، اعمل XOR، واسترجع الرسالة التانية من نص معروف. بعدين غيّر الـnonce وشوف الاسترجاع بيفشل.', en: '<b>Try this:</b> XOR the two ciphertexts and recover the second message from the known one. Then change the nonce and watch recovery fail.' },
  schematic: false,
  source: { label: 'NIST SP 800-38D §8 (GCM uniqueness requirement); RFC 5116', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.36 });
    var KEY = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
    var NONCE = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
    var P1 = 'TRANSFER 1000 TO ALICE';
    var MSGS = ['TRANSFER 9999 TO MALORY', 'TRANSFER 0500 TO EVE___', 'TRANSFER 7777 TO BOB____'];
    var mi = 0, freshNonce = false;

    var mRec = api.metric({ label: { ar: 'نسبة الاسترجاع', en: 'Recovered' } });
    var mNonce = api.metric({ label: { ar: 'الـnonce', en: 'Nonce' } });

    function bytes(s) { return CR.utf8(s); }
    function xor(a, b) { var o = [], i; for (i = 0; i < a.length; i++) o.push((a[i] ^ b[i]) & 255); return o; }
    function txt(arr) { var s = ''; for (var i = 0; i < arr.length; i++) s += (arr[i] >= 32 && arr[i] < 127) ? String.fromCharCode(arr[i]) : '·'; return s; }
    function hex(arr, n) { var s = ''; for (var i = 0; i < Math.min(arr.length, n || 12); i++) s += ('0' + arr[i].toString(16)).slice(-2); return s; }

    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة السرّية', en: 'Secret message' }, value: '0',
      options: MSGS.map(function (m, i) { return { value: String(i), label: { ar: '#' + (i + 1), en: '#' + (i + 1) } }; }),
      onchange: function (v) { mi = parseInt(v, 10); draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'nonce جديد للرسالة التانية', en: 'Fresh nonce for the second' }, value: false,
      onLabel: { ar: 'جديد', en: 'fresh' }, offLabel: { ar: 'متكرر', en: 'reused' },
      onchange: function (v) { freshNonce = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>القاعدة:</b> الـnonce مش سرّ، بس لازم ما يتكررش مع نفس المفتاح. العشوائي القصير بيتكرر بسرعة (محطة 35)، والعداد الآمن.',
      '<b>The rule:</b> a nonce is not secret, it just must never repeat under the same key. Short random nonces collide early (station 35); a counter is safe.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      var nonce2 = freshNonce ? NONCE.map(function (b, i) { return (b + 1) & 255; }) : NONCE;
      var c1 = CR.ctrCrypt(KEY, NONCE, bytes(P1), 1);
      var c2 = CR.ctrCrypt(KEY, nonce2, bytes(MSGS[mi]), 1);
      var xr = xor(c1, c2);
      var known = bytes(P1);
      var recovered = xor(xr, known);
      var rec = txt(recovered);
      var okChars = 0, i;
      for (i = 0; i < recovered.length; i++) if (recovered[i] === bytes(MSGS[mi])[i]) okChars++;
      var pct = Math.round(100 * okChars / recovered.length);

      CU.label(ctx, api.t('نفس المفتاح، ', 'same key, ') + (freshNonce ? api.t('nonce مختلف', 'different nonce') : api.t('nonce متكرر', 'repeated nonce')), x, y, freshNonce ? '#5bd97a' : '#ef6472', { size: 11 }); y += 20;
      CU.label(ctx, api.t('نص معروف', 'known') + ': "' + P1 + '"', x, y, '#8ea0bb', { size: 10 }); y += 18;
      CU.label(ctx, 'C1 = ' + hex(c1) + '…', x, y, '#37d6c2', { size: 10 }); y += 16;
      CU.label(ctx, 'C2 = ' + hex(c2) + '…', x, y, '#37d6c2', { size: 10 }); y += 18;
      CU.label(ctx, 'C1 ⊕ C2 = ' + hex(xr) + '…', x, y, '#f7b23f', { size: 10 }); y += 18;
      CU.label(ctx, api.t('⊕ النص المعروف = ', '⊕ known text = ') + '"' + rec + '"', x, y, freshNonce ? '#8ea0bb' : '#ef6472', { size: 11 }); y += 24;
      CU.label(ctx, freshNonce
        ? api.t('✗ nonce مختلف: التدفق مختلف والطرح ما بيديش حاجة مفهومة.', '✗ different nonce: the keystream differs and the XOR yields nothing readable.')
        : api.t('✓ الرسالة السرّية ظهرت: ' + pct + '% من الحروف مطابقة بلا مفتاح.', '✓ the secret message appears: ' + pct + '% of characters match, with no key.'),
        x, y, freshNonce ? '#8ea0bb' : '#5bd97a', { size: 11 });
      mRec.set(freshNonce ? api.t('فشل', 'failed') : pct + '%');
      mNonce.set(freshNonce ? api.t('جديد', 'fresh') : api.t('متكرر', 'reused'));
    }

    api.setTakeaway(api.t(
      'الـnonce مش تفصيلة: تكراره بيحوّل التشفير لاستبدال بلا مفتاح. في GCM بيسمح كمان بتزوير الوسوم، عشان كده العداد الآمن شرط مش تحسين.',
      'A nonce is not a detail: reusing it turns encryption into a keyless substitution. In GCM it also allows tag forgery, which is why a safe counter is a requirement, not an improvement.'));
    draw();
    api.anim(function () { draw(); });
  }
});
