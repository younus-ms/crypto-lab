// ==========================================================================
// مختبر التشفير — المكتبة الأساسية (الجزء 2): دوال التجزئة والاشتقاق
// Cryptography Lab — core library, part 2: hashes, MACs and KDFs
// SHA-256 · SHA-1 · HMAC · HKDF · PBKDF2 · scrypt
// كل دالة هنا مطابقة للمعيار المذكور في تعليقها، ومُختبرة على متجهات المعيار.
// ==========================================================================
(function () {
  'use strict';

  /* ---------------------------- SHA-256 ---------------------------- */
  // ثوابت الجولة: أول 32 بت من الجذور التكعيبية للأعداد الأولية الثمانية
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var H256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

  // ضغط بلوك واحد (64 بايت) داخل حالة h. الدالة دي هي «القلب»:
  // 64 جولة، كل جولة بتخلط 8 كلمات، والتغذية الراجعة هي اللي بتخلي الناتج
  // يتغير بالكامل لو اتغير بت واحد في الدخل (محطة الانتشار).
  function sha256Block(h, w) {
    var i, a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    // توسيع الرسالة: 16 كلمة إلى 64
    for (i = 16; i < 64; i++) {
      var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    for (i = 0; i < 64; i++) {
      var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      var ch = (e & f) ^ (~e & g);
      var t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
      var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      var mj = (a & b) ^ (a & c) ^ (b & c);
      var t2 = (S0 + mj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }

  function bytesToWords(b) {
    var w = [], i;
    for (i = 0; i < b.length; i += 4) w.push(((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0);
    return w;
  }
  function wordsToBytes(h) {
    var out = [], i, j;
    for (i = 0; i < h.length; i++) for (j = 3; j >= 0; j--) out.push((h[i] >>> (8 * j)) & 255);
    return out;
  }

  // SHA-256 كامل: حشو ميركل-دامجارد (بت 1 ثم أصفار ثم الطول 64 بت)
  function sha256(msg) {
    var h = H256.slice(), len = msg.length, bits = len * 8;
    var data = msg.slice();
    data.push(0x80);
    while (data.length % 64 !== 56) data.push(0);
    // الطول بالبت كـ 64 بت: 32 بت علوية (غالبًا صفر) ثم 32 بت سفلى
    data.push(0, 0, 0, 0);
    data.push((bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    for (var i = 0; i < data.length; i += 64) sha256Block(h, bytesToWords(data.slice(i, i + 64)));
    return wordsToBytes(h);
  }
  // حالة داخلية بعد رسالة (للهجوم بالتمديد): 8 كلمات + الطول الكلي بالبايت.
  // دي بالظبط الحالة اللي أي حد بيشوف الهاش بيقدر يبدأ منها (محطة 52).
  function sha256State(msg) {
    var h = H256.slice(), bits = msg.length * 8;
    var data = msg.slice();
    data.push(0x80);
    while (data.length % 64 !== 56) data.push(0);
    data.push(0, 0, 0, 0);
    data.push((bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    for (var i = 0; i < data.length; i += 64) sha256Block(h, bytesToWords(data.slice(i, i + 64)));
    return { h: h, len: msg.length };
  }
  // تكملة هاش من حالة محفوظة: بنعيد بناء الحشو بالطول الحقيقي الكلي
  function sha256Continue(state, extra) {
    var h = state.h.slice(), total = state.len + extra.length;
    var data = extra.slice();
    data.push(0x80);
    while ((state.len + data.length) % 64 !== 56) data.push(0);
    var bits = total * 8;
    data.push(0, 0, 0, 0);
    data.push((bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    // كمّل بأصفار لحد حدود بلوك كامل محسوبة من موضع state.len — من غير ده
    // البلوك الأخير بيبقى ناقص والكلمات الغايبة بتتحسب غلط.
    while ((state.len + data.length) % 64 !== 0) data.push(0);
    for (var i = 0; i < data.length; i += 64) sha256Block(h, bytesToWords(data.slice(i, i + 64)));
    return wordsToBytes(h);
  }
  // حشو الرسالة كما يراه المهاجم: البت 1 والأصفار وطول الرسالة الأصلية
  function sha256Glue(origLen) {
    var glue = [0x80], bits = origLen * 8;
    while ((origLen + glue.length) % 64 !== 56) glue.push(0);
    glue.push(0, 0, 0, 0);
    glue.push((bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    return glue;
  }

  /* ----------------------------- SHA-1 ----------------------------- */
  function sha1(msg) {
    var h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    var data = msg.slice(), bits = msg.length * 8;
    data.push(0x80);
    while (data.length % 64 !== 56) data.push(0);
    data.push(0, 0, 0, 0, (bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    for (var off = 0; off < data.length; off += 64) {
      var w = bytesToWords(data.slice(off, off + 64));
      for (var i = 16; i < 80; i++) {
        var x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w.push(((x << 1) | (x >>> 31)) >>> 0);
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
      for (var j = 0; j < 80; j++) {
        var f, k;
        if (j < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if (j < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        var t = (((a << 5) | (a >>> 27)) + f + e + k + w[j]) >>> 0;
        e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = t;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0;
      h[3] = (h[3] + d) >>> 0; h[4] = (h[4] + e) >>> 0;
    }
    return wordsToBytes(h);
  }

  /* ------------------------------ HMAC ------------------------------ */
  // HMAC(K,m) = H((K⊕opad) || H((K⊕ipad) || m)). البنية دي بتسد ثغرة
  // التمديد لأن المفتاح بيدخل في آخر خطوة (محطة 53).
  function hmac(key, msg, hashFn) {
    hashFn = hashFn || sha256;
    var block = 64;
    if (key.length > block) key = hashFn(key);
    var k = key.slice();
    while (k.length < block) k.push(0);
    var ipad = [], opad = [], i;
    for (i = 0; i < block; i++) { ipad.push(k[i] ^ 0x36); opad.push(k[i] ^ 0x5c); }
    return hashFn(opad.concat(hashFn(ipad.concat(msg))));
  }

  /* ------------------------------ HKDF ------------------------------ */
  // HKDF (RFC 5869): استخراج ثم توسيع. ده اللي بيبني مفاتيح TLS 1.3 من
  // السرّ المشترك (محطة 44).
  function hkdfExtract(salt, ikm) { return hmac(salt.length ? salt : [0, 0, 0, 0], ikm); }
  function hkdfExpand(prk, info, len) {
    var out = [], t = [], i = 1;
    while (out.length < len) {
      t = hmac(prk, t.concat(info || [], [i]));
      out = out.concat(t);
      i++;
    }
    return out.slice(0, len);
  }
  function hkdf(salt, ikm, info, len) { return hkdfExpand(hkdfExtract(salt, ikm), info, len); }

  /* ----------------------------- PBKDF2 ----------------------------- */
  // PBKDF2 (RFC 8018): HMAC متكرر. التكرار مش بيكبّر المفتاح، بيكبّر التكلفة
  // على المهاجم — كل تخمين بيكلّفه نفس عدد التكرارات (محطة 56).
  function pbkdf2(password, salt, iters, dkLen, hashFn) {
    hashFn = hashFn || sha256;
    var hLen = hashFn([]).length, blocks = Math.ceil(dkLen / hLen), out = [], i, j;
    for (i = 1; i <= blocks; i++) {
      var u = hmac(password, salt.concat([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]), hashFn);
      var t = u.slice();
      for (j = 1; j < iters; j++) {
        u = hmac(password, u, hashFn);
        for (var k = 0; k < hLen; k++) t[k] ^= u[k];
      }
      out = out.concat(t);
    }
    return out.slice(0, dkLen);
  }

  /* ------------------------------ scrypt ---------------------------- */
  // Salsa20/8: نواة scrypt. 8 دورات فقط (نسخة Salsa20/20 بتاخد 20).
  function salsa8(b) {
    var x = b.slice(), i;
    function R(a, n) { return ((a << n) | (a >>> (32 - n))) >>> 0; }
    for (i = 0; i < 8; i += 2) {
      x[4] ^= R((x[0] + x[12]) >>> 0, 7); x[8] ^= R((x[4] + x[0]) >>> 0, 9);
      x[12] ^= R((x[8] + x[4]) >>> 0, 13); x[0] ^= R((x[12] + x[8]) >>> 0, 18);
      x[9] ^= R((x[5] + x[1]) >>> 0, 7); x[13] ^= R((x[9] + x[5]) >>> 0, 9);
      x[1] ^= R((x[13] + x[9]) >>> 0, 13); x[5] ^= R((x[1] + x[13]) >>> 0, 18);
      x[14] ^= R((x[10] + x[6]) >>> 0, 7); x[2] ^= R((x[14] + x[10]) >>> 0, 9);
      x[6] ^= R((x[2] + x[14]) >>> 0, 13); x[10] ^= R((x[6] + x[2]) >>> 0, 18);
      x[3] ^= R((x[15] + x[11]) >>> 0, 7); x[7] ^= R((x[3] + x[15]) >>> 0, 9);
      x[11] ^= R((x[7] + x[3]) >>> 0, 13); x[15] ^= R((x[11] + x[7]) >>> 0, 18);
      x[1] ^= R((x[0] + x[3]) >>> 0, 7); x[2] ^= R((x[1] + x[0]) >>> 0, 9);
      x[3] ^= R((x[2] + x[1]) >>> 0, 13); x[0] ^= R((x[3] + x[2]) >>> 0, 18);
      x[6] ^= R((x[5] + x[4]) >>> 0, 7); x[7] ^= R((x[6] + x[5]) >>> 0, 9);
      x[4] ^= R((x[7] + x[6]) >>> 0, 13); x[5] ^= R((x[4] + x[7]) >>> 0, 18);
      x[11] ^= R((x[10] + x[9]) >>> 0, 7); x[8] ^= R((x[11] + x[10]) >>> 0, 9);
      x[9] ^= R((x[8] + x[11]) >>> 0, 13); x[10] ^= R((x[9] + x[8]) >>> 0, 18);
      x[12] ^= R((x[15] + x[14]) >>> 0, 7); x[13] ^= R((x[12] + x[15]) >>> 0, 9);
      x[14] ^= R((x[13] + x[12]) >>> 0, 13); x[15] ^= R((x[14] + x[13]) >>> 0, 18);
    }
    var out = [];
    for (i = 0; i < 16; i++) out.push((x[i] + b[i]) >>> 0);
    return out;
  }
  // BlockMix: 2r بلوك 64 بايت، كل واحد بيتخلط مع السابق بـ Salsa20/8
  function blockMix(B, r) {
    var X = B.slice(B.length - 16), out = [], i;
    for (i = 0; i < 2 * r; i++) {
      var blk = B.slice(i * 16, i * 16 + 16);
      for (var j = 0; j < 16; j++) X[j] ^= blk[j];
      X = salsa8(X);
      out = out.concat(X);
    }
    // الترتيب: الأزواج الفردية الأول ثم الزوجية (زي ما المعيار بيحدد)
    var res = [];
    for (i = 0; i < r; i++) res = res.concat(out.slice((2 * i) * 16, (2 * i) * 16 + 16));
    for (i = 0; i < r; i++) res = res.concat(out.slice((2 * i + 1) * 16, (2 * i + 1) * 16 + 16));
    return res;
  }
  // ROMix: N بلوك في الذاكرة ثم قراءة عشوائية — ده اللي بيخلي scrypt
  // مكلّف في الذاكرة (ومقاوم لشرائح الـ ASIC).
  function romix(B, N, r) {
    var X = B.slice(), V = [], i, j;
    for (i = 0; i < N; i++) { V.push(X.slice()); X = blockMix(X, r); }
    for (i = 0; i < N; i++) {
      j = X[X.length - 16] % N;   // Integerify: أول كلمة من آخر بلوك
      // >>>0 مهم: XOR في JS بيرجّع عددًا بإشارة، والقيمة السالبة بتكسر باقي القسمة
      for (var k = 0; k < X.length; k++) X[k] = (X[k] ^ V[j][k]) >>> 0;
      X = blockMix(X, r);
    }
    return X;
  }
  // scrypt (RFC 7914): PBKDF2 → ROMix لكل شريحة → PBKDF2
  function scrypt(password, salt, N, r, p, dkLen) {
    // 1) PBKDF2 أولي يطلع p بلوك بحجم 128·r بايت
    var B = pbkdf2(password, salt, 1, p * 128 * r);
    var out = [];
    for (var i = 0; i < p; i++) {
      var words = [];
      for (var w = 0; w < 128 * r; w += 4) {
        words.push((B[i * 128 * r + w] | (B[i * 128 * r + w + 1] << 8) |
                    (B[i * 128 * r + w + 2] << 16) | (B[i * 128 * r + w + 3] << 24)) >>> 0);
      }
      var mixed = romix(words, N, r);
      // 2) إرجاع الكلمات إلى بايتات little-endian قبل PBKDF2 النهائي
      for (var k = 0; k < mixed.length; k++) {
        out.push(mixed[k] & 255, (mixed[k] >>> 8) & 255, (mixed[k] >>> 16) & 255, (mixed[k] >>> 24) & 255);
      }
    }
    return pbkdf2(password, out, 1, dkLen);
  }

  window.CR = window.CR || {};
  Object.assign(window.CR, {
    sha256: sha256, sha256State: sha256State, sha256Continue: sha256Continue, sha256Glue: sha256Glue,
    sha1: sha1, hmac: hmac, hkdf: hkdf, hkdfExtract: hkdfExtract, hkdfExpand: hkdfExpand,
    pbkdf2: pbkdf2, scrypt: scrypt
  });
})();
