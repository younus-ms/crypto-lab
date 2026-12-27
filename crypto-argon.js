// ==========================================================================
// مختبر التشفير — المكتبة الأساسية (الجزء 3): BLAKE2b و Argon2id و Poly1305
// Cryptography Lab — core library, part 3: BLAKE2b, Argon2id, Poly1305
//
// الأرقام 64 بت في جافاسكريبت بتُمثَّل بزوج 32 بت [lo, hi]، وكل العمليات
// (جمع، إزاحة، XOR) مكتوبة يدويًا. السبب: من غير مكتبات، ولازم النتيجة
// تطابق المعيار بت واحد.
// ==========================================================================
(function () {
  'use strict';

  /* ---------------------- عمليات 64 بت على أزواج ---------------------- */
  function add64(a, b) {
    var lo = (a[0] + b[0]) >>> 0;
    var carry = lo < (a[0] >>> 0) ? 1 : 0;
    return [lo, (a[1] + b[1] + carry) >>> 0];
  }
  function xor64(a, b) { return [(a[0] ^ b[0]) >>> 0, (a[1] ^ b[1]) >>> 0]; }
  function rotr64(a, n) {
    var lo = a[0], hi = a[1];
    if (n >= 32) { var t = lo; lo = hi; hi = t; n -= 32; }
    if (n === 0) return [lo >>> 0, hi >>> 0];
    return [((lo >>> n) | (hi << (32 - n))) >>> 0, ((hi >>> n) | (lo << (32 - n))) >>> 0];
  }
  // BlaMka: الجمع المعدَّل في Argon2: a + b + 2·(a_lo32 · b_lo32)
  // الضرب ده هو اللي بيخلي الحساب مكلف على العتاد المتخصص (ASIC/GPU).
  function blamka64(a, b) {
    // ضرب 32×32 → 64 بأربع قطع 16 بت (بدون أخطاء تقريب)
    var al = a[0] & 0xffff, ah = a[0] >>> 16, bl = b[0] & 0xffff, bh = b[0] >>> 16;
    var ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    var mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
    var plo = (((mid & 0xffff) << 16) | (ll & 0xffff)) >>> 0;
    var phi = (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
    var two = [((plo << 1) >>> 0), (((phi << 1) | (plo >>> 31)) >>> 0)];
    return add64(add64(a, b), two);
  }

  /* ----------------------------- BLAKE2b ----------------------------- */
  // ثوابت BLAKE2b مكتوبة كأزواج [lo, hi] (الجزء السفلي أولًا) عشان تطابق
  // تمثيل الكلمات 64 بت في الملف: كل كلمة عند [2i] = lo و[2i+1] = hi.
  var IVB = [0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1,
             0xa54ff53a, 0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab,
             0x137e2179, 0x5be0cd19];
  var SIGB = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
  ];
  // دالة G في BLAKE2b: تعمل على 4 كلمات 64 بت + كلمتين من الرسالة
  function b2G(v, a, b, c, d, x, y) {
    v[a] = add64(add64(v[a], v[b]), x);
    v[d] = rotr64(xor64(v[d], v[a]), 32);
    v[c] = add64(v[c], v[d]);
    v[b] = rotr64(xor64(v[b], v[c]), 24);
    v[a] = add64(add64(v[a], v[b]), y);
    v[d] = rotr64(xor64(v[d], v[a]), 16);
    v[c] = add64(v[c], v[d]);
    v[b] = rotr64(xor64(v[b], v[c]), 63);
  }
  // ضغط بلوك واحد: 12 جولة، ترتيب الرسالة من جدول SIGB
  function b2Compress(h, block, t, last) {
    var v = [], m = [], i;
    for (i = 0; i < 8; i++) v.push([h[2 * i] >>> 0, h[2 * i + 1] >>> 0]);
    for (i = 0; i < 8; i++) v.push([IVB[2 * i] >>> 0, IVB[2 * i + 1] >>> 0]);
    v[12] = xor64(v[12], [t >>> 0, Math.floor(t / 4294967296) >>> 0]);
    if (last) v[14] = xor64(v[14], [0xffffffff, 0xffffffff]);
    for (i = 0; i < 16; i++) {
      m.push([(block[8 * i] | (block[8 * i + 1] << 8) | (block[8 * i + 2] << 16) | (block[8 * i + 3] << 24)) >>> 0,
              (block[8 * i + 4] | (block[8 * i + 5] << 8) | (block[8 * i + 6] << 16) | (block[8 * i + 7] << 24)) >>> 0]);
    }
    for (var r = 0; r < 12; r++) {
      var s = SIGB[r % 10];
      b2G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]); b2G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
      b2G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]); b2G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
      b2G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]); b2G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
      b2G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]); b2G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (i = 0; i < 8; i++) {
      var p = xor64(xor64([h[2 * i], h[2 * i + 1]], v[i]), v[i + 8]);
      h[2 * i] = p[0]; h[2 * i + 1] = p[1];
    }
  }
  // BLAKE2b كامل: outLen بالبايت (1..64)، مفتاح اختياري
  function blake2b(input, outLen, key) {
    outLen = outLen || 64;
    key = key || [];
    var h = IVB.slice(0, 16);
    h[0] = (h[0] ^ (0x01010000 ^ (key.length << 8) ^ outLen)) >>> 0;
    var data = key.length ? key.concat(new Array(128 - key.length).fill(0)).concat(input) : input.slice();
    if (!data.length) data = [];
    var t = 0, i;
    if (!data.length) {
      b2Compress(h, new Array(128).fill(0), 0, true);
    } else {
      for (i = 0; i < data.length; i += 128) {
        var blk = data.slice(i, i + 128);
        t += blk.length;
        var isLast = i + 128 >= data.length;
        if (blk.length < 128) blk = blk.concat(new Array(128 - blk.length).fill(0));
        b2Compress(h, blk, t, isLast);
      }
    }
    var out = [];
    for (i = 0; i < 16; i++) out.push(h[i] & 255, (h[i] >>> 8) & 255, (h[i] >>> 16) & 255, (h[i] >>> 24) & 255);
    return out.slice(0, outLen);
  }
  function le32(n) { return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]; }
  // H' (RFC 9106): توسيع مخرَج BLAKE2b لأي طول — بنستخدمه لبناء بلوكات 1024 بايت
  function blake2bLong(input, outLen) {
    if (outLen <= 64) return blake2b(le32(outLen).concat(input), outLen);
    // كل بلوك وسيط بيساهم بـ 32 بايت بس، والبلوك الأخير بطول الباقي بالظبط.
    var out = [], v = blake2b(le32(outLen).concat(input), 64);
    out = out.concat(v.slice(0, 32));
    var todo = outLen - 32;
    while (todo > 64) { v = blake2b(v, 64); out = out.concat(v.slice(0, 32)); todo -= 32; }
    out = out.concat(blake2b(v, todo));
    return out.slice(0, outLen);
  }

  /* ----------------------------- Argon2id ---------------------------- */
  // Argon2id (RFC 9106) — بنستخدم BigInt عشان كلمات 64 بت تبقى واضحة
  // ومضمونة: البلوك 1024 بايت = 128 كلمة، وكل كلمة BigInt 64 بت.
  // ده أبطأ من تمثيل 32 بت لكنه أوضح بكتير وأسهل في المراجعة.
  var M64 = (1n << 64n) - 1n;
  function bFromBytes(b) {
    var a = new Array(128), i, j;
    for (i = 0; i < 128; i++) {
      var w = 0n;
      for (j = 7; j >= 0; j--) w = (w << 8n) | BigInt(b[i * 8 + j] & 255);
      a[i] = w;
    }
    return a;
  }
  function bToBytes(a) {
    var out = [], i, j;
    for (i = 0; i < 128; i++) {
      var w = a[i];
      for (j = 0; j < 8; j++) { out.push(Number(w & 255n)); w >>= 8n; }
    }
    return out;
  }
  // BlaMka: a + b + 2·(a_lo32 · b_lo32) — الضرب ده هو اللي بيكلّف العتاد المتخصص
  function fB(x, y) {
    return (x + y + 2n * ((x & 0xffffffffn) * (y & 0xffffffffn))) & M64;
  }
  function rot(x, n) { return ((x >> n) | (x << (64n - n))) & M64; }
  // دالة G في Argon2: نفس بنية BLAKE2b لكن بجمع BlaMka وبدون رسالة
  function aG(v, a, b, c, d) {
    v[a] = fB(v[a], v[b]); v[d] = rot(v[d] ^ v[a], 32n);
    v[c] = fB(v[c], v[d]); v[b] = rot(v[b] ^ v[c], 24n);
    v[a] = fB(v[a], v[b]); v[d] = rot(v[d] ^ v[a], 16n);
    v[c] = fB(v[c], v[d]); v[b] = rot(v[b] ^ v[c], 63n);
  }
  function round16(v, o) {
    aG(v, o + 0, o + 4, o + 8, o + 12); aG(v, o + 1, o + 5, o + 9, o + 13);
    aG(v, o + 2, o + 6, o + 10, o + 14); aG(v, o + 3, o + 7, o + 11, o + 15);
    aG(v, o + 0, o + 5, o + 10, o + 15); aG(v, o + 1, o + 6, o + 11, o + 12);
    aG(v, o + 2, o + 7, o + 8, o + 13); aG(v, o + 3, o + 4, o + 9, o + 14);
  }
  // دالة الضغط G(X,Y) = P(X⊕Y) ⊕ X ⊕ Y  (8 صفوف ثم 8 أعمدة)
  function fillBlock(prev, ref, next, withXor) {
    var R = new Array(128), Q = new Array(128), i, k;
    for (i = 0; i < 128; i++) { R[i] = prev[i] ^ ref[i]; Q[i] = R[i]; }
    for (i = 0; i < 8; i++) round16(Q, 16 * i);
    for (i = 0; i < 8; i++) {
      var idx = [2 * i, 2 * i + 1, 2 * i + 16, 2 * i + 17, 2 * i + 32, 2 * i + 33, 2 * i + 48, 2 * i + 49,
                 2 * i + 64, 2 * i + 65, 2 * i + 80, 2 * i + 81, 2 * i + 96, 2 * i + 97, 2 * i + 112, 2 * i + 113];
      var tmp = [];
      for (k = 0; k < 16; k++) tmp.push(Q[idx[k]]);
      round16(tmp, 0);
      for (k = 0; k < 16; k++) Q[idx[k]] = tmp[k];
    }
    for (i = 0; i < 128; i++) {
      var base = withXor ? next[i] : 0n;
      next[i] = (base ^ R[i] ^ Q[i]) & M64;
    }
  }
  // الجزء العلوي من ضرب عددين 32 بت: floor(a·b / 2^32) — دقيق بدون أعداد 64 بت
  function mulHigh32(a, b) {
    var al = a & 0xffff, ah = a >>> 16, bl = b & 0xffff, bh = b >>> 16;
    var ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    var mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
    return (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
  }
  function concatAll(arrs) {
    var out = [];
    for (var i = 0; i < arrs.length; i++) for (var j = 0; j < arrs[i].length; j++) out.push(arrs[i][j] & 255);
    return out;
  }
  // argon2id(password, salt, memoryKiB, passes, parallelism, hashLen)
  function argon2id(password, salt, mKiB, t, p, hashLen) {
    p = p || 1;
    var laneLen = Math.floor(mKiB / (4 * p)) * 4;   // م' = 4·p·⌊m/(4p)⌋
    var q = laneLen / 4;                            // طول الشريحة
    var H0 = blake2b(concatAll([
      le32(p), le32(hashLen), le32(laneLen), le32(t), le32(0x13), le32(2),
      le32(password.length), password, le32(salt.length), salt, le32(0), le32(0)
    ]), 64);
    var B = [];
    for (var l = 0; l < p; l++) {
      var lane = [];
      lane.push(bFromBytes(blake2bLong(concatAll([H0, le32(0), le32(l)]), 1024)));
      lane.push(bFromBytes(blake2bLong(concatAll([H0, le32(1), le32(l)]), 1024)));
      for (var k = 2; k < laneLen; k++) lane.push(new Array(128).fill(0n));
      B.push(lane);
    }
    // بلوك العناوين للوضع المستقل عن البيانات (أول شريحتين في أول جولة)
    function addressBlock(lane, slice, counter, pass) {
      var input = new Array(128).fill(0n);
      var words = [pass, lane, slice, laneLen, t, 2, counter];
      for (var i = 0; i < 7; i++) input[i] = BigInt(words[i] >>> 0);
      var zero = new Array(128).fill(0n), tmp = new Array(128).fill(0n), out = new Array(128).fill(0n);
      fillBlock(zero, input, tmp, false);
      fillBlock(zero, tmp, out, false);
      return out;
    }
    for (var pass = 0; pass < t; pass++) {
      for (var slice = 0; slice < 4; slice++) {
        for (var laneI = 0; laneI < p; laneI++) {
          var dataIndependent = (pass === 0 && slice < 2);
          var addr = null, counter = 0;
          if (dataIndependent) { counter = 1; addr = addressBlock(laneI, slice, counter, pass); }
          for (var idx = 0; idx < q; idx++) {
            if (pass === 0 && slice === 0 && idx < 2) continue;
            var curr = slice * q + idx;
            var prev = (curr % laneLen === 0) ? curr + laneLen - 1 : curr - 1;
            var pseudo, refLane;
            if (dataIndependent) {
              if (idx % 128 === 0 && idx > 0) { counter++; addr = addressBlock(laneI, slice, counter, pass); }
              pseudo = addr[idx % 128];
              refLane = Number((addr[idx % 128] >> 32n) % BigInt(p));
            } else {
              pseudo = B[laneI][prev][0];
              refLane = Number((B[laneI][prev][0] >> 32n) % BigInt(p));
              if (pass === 0 && slice === 0) refLane = laneI;
            }
            // مساحة المرجع المسموح بها (كل ما مضى ما عدا البلوك الحالي)
            var area;
            if (pass === 0) {
              if (slice === 0 || refLane === laneI) area = curr - 1;
              else if (idx === 0) area = slice * q - 1;
              else area = slice * q;
            } else {
              if (refLane === laneI) area = laneLen - q + idx - 1;
              else if (idx === 0) area = laneLen - q - 1;
              else area = laneLen - q;
            }
            if (area < 1) area = 1;
            // اختيار المرجع: مربّع القيمة العشوائية ثم انعكاس على المساحة
            var J1 = Number(pseudo & 0xffffffffn);
            var rp = mulHigh32(J1, J1);
            var rel = area - 1 - mulHigh32(area, rp);
            var startPos = (pass === 0) ? 0 : ((slice === 3) ? 0 : (slice + 1) * q);
            var refIdx = (startPos + rel) % laneLen;
            fillBlock(B[laneI][prev], B[refLane][refIdx], B[laneI][curr], pass > 0);
          }
        }
      }
    }
    var final = B[0][laneLen - 1].slice();
    for (var q2 = 1; q2 < p; q2++) for (var z = 0; z < 128; z++) final[z] = (final[z] ^ B[q2][laneLen - 1][z]) & M64;
    // الوسم النهائي = H'(البلوك الأخير) — بدون H0 (RFC 9106 §3.4)
    return blake2bLong(bToBytes(final), hashLen);
  }

  /* ---------------------------- Poly1305 ---------------------------- */
  // Poly1305 (RFC 8439): MAC بضرب أعداد 130 بت. بنستخدم BigInt لأن الوضوح
  // أهم من السرعة في محطة تعليمية.
  function poly1305(key, msg) {
    var r = 0n, s = 0n, i;
    for (i = 15; i >= 0; i--) r = (r << 8n) | BigInt(key[i]);
    r &= 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    for (i = 31; i >= 16; i--) s = (s << 8n) | BigInt(key[i]);
    var p = (1n << 130n) - 5n, acc = 0n;
    for (i = 0; i < msg.length; i += 16) {
      var blk = msg.slice(i, i + 16), n = 0n;
      for (var j = blk.length - 1; j >= 0; j--) n = (n << 8n) | BigInt(blk[j]);
      n += (1n << BigInt(8 * blk.length));
      acc = ((acc + n) * r) % p;
    }
    acc = (acc + s) % (1n << 128n);
    var out = [];
    for (i = 0; i < 16; i++) { out.push(Number(acc & 255n)); acc >>= 8n; }
    return out;
  }

  window.CR = window.CR || {};
  Object.assign(window.CR, {
    blake2b: blake2b, blake2bLong: blake2bLong, argon2id: argon2id, poly1305: poly1305, b2Compress: b2Compress
  });
})();
