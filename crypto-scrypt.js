/* ============================================================
   scrypt (RFC 7914) — تنفيذ كامل داخل الملف
   ليه ملف لوحده؟ عشان نقدر نختبره في node من غير المتصفح،
   وعشان المحطة تقدر تشوف الذاكرة (V) اللي الخوارزمية بتستهلكها.
   ============================================================ */
(function () {
  'use strict';

  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }

  // نواة Salsa20/8: ٨ دورات على ١٦ كلمة (RFC 7914 §3)
  function salsa8(B) {
    var x = new Uint32Array(16), i;
    for (i = 0; i < 16; i++) x[i] = B[i];
    for (var r = 0; r < 4; r++) {
      // أعمدة
      x[4] ^= rotl((x[0] + x[12]) >>> 0, 7);
      x[8] ^= rotl((x[4] + x[0]) >>> 0, 9);
      x[12] ^= rotl((x[8] + x[4]) >>> 0, 13);
      x[0] ^= rotl((x[12] + x[8]) >>> 0, 18);
      x[9] ^= rotl((x[5] + x[1]) >>> 0, 7);
      x[13] ^= rotl((x[9] + x[5]) >>> 0, 9);
      x[1] ^= rotl((x[13] + x[9]) >>> 0, 13);
      x[5] ^= rotl((x[1] + x[13]) >>> 0, 18);
      x[14] ^= rotl((x[10] + x[6]) >>> 0, 7);
      x[2] ^= rotl((x[14] + x[10]) >>> 0, 9);
      x[6] ^= rotl((x[2] + x[14]) >>> 0, 13);
      x[10] ^= rotl((x[6] + x[2]) >>> 0, 18);
      x[3] ^= rotl((x[15] + x[11]) >>> 0, 7);
      x[7] ^= rotl((x[3] + x[15]) >>> 0, 9);
      x[11] ^= rotl((x[7] + x[3]) >>> 0, 13);
      x[15] ^= rotl((x[11] + x[7]) >>> 0, 18);
      // صفوف
      x[1] ^= rotl((x[0] + x[3]) >>> 0, 7);
      x[2] ^= rotl((x[1] + x[0]) >>> 0, 9);
      x[3] ^= rotl((x[2] + x[1]) >>> 0, 13);
      x[0] ^= rotl((x[3] + x[2]) >>> 0, 18);
      x[6] ^= rotl((x[5] + x[4]) >>> 0, 7);
      x[7] ^= rotl((x[6] + x[5]) >>> 0, 9);
      x[4] ^= rotl((x[7] + x[6]) >>> 0, 13);
      x[5] ^= rotl((x[4] + x[7]) >>> 0, 18);
      x[11] ^= rotl((x[10] + x[9]) >>> 0, 7);
      x[8] ^= rotl((x[11] + x[10]) >>> 0, 9);
      x[9] ^= rotl((x[8] + x[11]) >>> 0, 13);
      x[10] ^= rotl((x[9] + x[8]) >>> 0, 18);
      x[12] ^= rotl((x[15] + x[14]) >>> 0, 7);
      x[13] ^= rotl((x[12] + x[15]) >>> 0, 9);
      x[14] ^= rotl((x[13] + x[12]) >>> 0, 13);
      x[15] ^= rotl((x[14] + x[13]) >>> 0, 18);
    }
    for (i = 0; i < 16; i++) B[i] = (B[i] + x[i]) >>> 0;
    return B;
  }

  // BlockMix: ٢r بلوك، كل واحد ١٦ كلمة؛ المخرج بترتيب زوجي/فردي
  function blockMix(B, r) {
    var X = new Uint32Array(16), i, j;
    var last = (2 * r - 1) * 16;
    for (i = 0; i < 16; i++) X[i] = B[last + i];
    var Y = new Uint32Array(32 * r);
    for (i = 0; i < 2 * r; i++) {
      for (j = 0; j < 16; j++) X[j] ^= B[i * 16 + j];
      salsa8(X);
      var dst = (i % 2 === 0 ? i / 2 : r + (i - 1) / 2) * 16;
      for (j = 0; j < 16; j++) Y[dst + j] = X[j];
    }
    return Y;
  }

  // ROMix: N بلوك بيتخزّنوا كلهم في الذاكرة، وبعدين لفات قراءة عشوائية
  function romix(B, N, r, onStep) {
    var X = B, V = [], i, j;
    var size = 32 * r;
    for (i = 0; i < N; i++) {
      V.push(new Uint32Array(X));
      X = blockMix(X, r);
      if (onStep) onStep(i, N, V);
    }
    for (i = 0; i < N; i++) {
      var jj = X[size - 16] % N; // Integerify: آخر بلوك
      var T = new Uint32Array(size);
      for (j = 0; j < size; j++) T[j] = X[j] ^ V[jj][j];
      X = blockMix(T, r);
    }
    return X;
  }

  function scryptDemo(password, salt, N, r, p, dkLen, onStep) {
    var B = window.CR.pbkdf2(password, salt, 1, p * 128 * r);
    var out = [], i, j;
    for (i = 0; i < p; i++) {
      var words = new Uint32Array(32 * r);
      for (j = 0; j < 32 * r; j++) {
        var b = i * 128 * r + j * 4;
        words[j] = (B[b] | (B[b + 1] << 8) | (B[b + 2] << 16) | (B[b + 3] << 24)) >>> 0;
      }
      var X = romix(words, N, r, onStep);
      for (j = 0; j < 32 * r; j++) {
        out.push(X[j] & 255, (X[j] >>> 8) & 255, (X[j] >>> 16) & 255, (X[j] >>> 24) & 255);
      }
    }
    return { dk: window.CR.pbkdf2(password, out, 1, dkLen), blocks: out.length };
  }

  window.CR = window.CR || {};
  window.CR.scryptDemo = scryptDemo;
  window.CR.salsa8 = salsa8;
  window.CR.blockMix = blockMix;
})();
