// ==========================================================================
// مختبر التشفير — المكتبة الأساسية (الجزء 1): البايتات، GF(2^8)، AES، الأوضاع
// Cryptography Lab — core library, part 1: bytes, GF(2^8), AES, modes
//
// كل الخوارزميات هنا مكتوبة من الصفر بالجافاسكريبت العادي (بدون مكتبات) لأن
// الملف لازم يشتغل offline. كل دالة فيها تعليق عربي يقول بتعمل إيه وليه.
// ==========================================================================
window.CR = (function () {
  'use strict';

  /* ---------------------------- 1) البايتات ---------------------------- */

  // تحويل نص إلى بايتات UTF-8 (العربي بياخد بايتين، الإيموجي 4)
  function utf8(s) {
    if (typeof TextEncoder !== 'undefined') return Array.from(new TextEncoder().encode(s));
    var out = [], i, c;
    for (i = 0; i < s.length; i++) {
      c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c >= 0xd800 && c <= 0xdbff) {
        var c2 = s.charCodeAt(++i);
        var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return out;
  }
  // العكس: بايتات UTF-8 إلى نص
  function fromUtf8(b) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(new Uint8Array(b));
    return b.map(function (x) { return String.fromCharCode(x); }).join('');
  }
  // بايتات إلى نص hex بحروف كبيرة — الشكل اللي بنشوف بيه التشفير على الشاشة
  function hex(b) {
    var s = '', i;
    for (i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s.toUpperCase();
  }
  // نص hex إلى بايتات (يتجاهل المسافات والشرطات)
  function unhex(s) {
    s = String(s).replace(/[^0-9a-fA-F]/g, '');
    if (s.length % 2) s = '0' + s;
    var out = [], i;
    for (i = 0; i < s.length; i += 2) out.push(parseInt(s.substr(i, 2), 16));
    return out;
  }
  // base64 — ترميز، مش تشفير (المحطة 9 بتشرح الفرق)
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64(b) {
    var out = '', i;
    for (i = 0; i < b.length; i += 3) {
      var n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
      out += i + 1 < b.length ? B64[(n >> 6) & 63] : '=';
      out += i + 2 < b.length ? B64[n & 63] : '=';
    }
    return out;
  }
  function unb64(s) {
    var out = [], buf = 0, bits = 0, i, v;
    for (i = 0; i < s.length; i++) {
      v = B64.indexOf(s[i]);
      if (v < 0) continue;
      buf = (buf << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
    }
    return out;
  }
  // XOR بين مصفوفتين بنفس الطول
  function xor(a, b) {
    var out = [], i;
    for (i = 0; i < a.length; i++) out.push((a[i] ^ b[i % b.length]) & 0xff);
    return out;
  }
  function concat() {
    var out = [], i, j;
    for (i = 0; i < arguments.length; i++) for (j = 0; j < arguments[i].length; j++) out.push(arguments[i][j] & 0xff);
    return out;
  }
  // بايتات عشوائية من مولّد النظام (crypto.getRandomValues) — ده المصدر الآمن
  function rand(n) {
    var a = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
    else for (var i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    return Array.from(a);
  }
  // مقارنة بزمن ثابت: بنلف على كل البايتات وما بنقفش عند أول اختلاف
  // (المحطة 62 بتوضح ليه التوقف المبكر بيسرّب معلومات بالتوقيت)
  function ctEqual(a, b) {
    if (a.length !== b.length) return false;
    var d = 0, i;
    for (i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  function zeros(n) { var a = [], i; for (i = 0; i < n; i++) a.push(0); return a; }
  function bytesOf(str) { return utf8(String(str)); }

  /* ------------------------- 2) حقل GF(2^8) ------------------------- */
  // الضرب في GF(2^8) بمعامل AES: x^8+x^4+x^3+x+1 (0x11B).
  // بنستخدم طريقة الفلاح الروسي: مضاعفة + اختزال بالـ 0x1B عند الفيض.
  function gmul(a, b) {
    var p = 0, i;
    for (i = 0; i < 8; i++) {
      if (b & 1) p ^= a;
      var hi = a & 0x80;
      a = (a << 1) & 0xff;
      if (hi) a ^= 0x1b;
      b >>= 1;
    }
    return p;
  }
  // مقلوب الضرب بالقوة: a^254 = a^-1 في GF(2^8) (لأن a^255 = 1)
  function ginv(a) {
    if (a === 0) return 0;
    var r = 1, i;
    for (i = 0; i < 254; i++) r = gmul(r, a);
    return r;
  }

  /* ---------------------------- 3) AES ---------------------------- */
  // بناء جدول S-box من تعريفه الرياضي: مقلوب الضرب في GF(2^8) ثم تحويل أفيني
  // ثابت (المحطة 14 بتعرض الخطوتين على الشاشة). الجدول مش «أرقام سحرية».
  var SBOX = new Uint8Array(256), INV_SBOX = new Uint8Array(256);
  (function () {
    for (var a = 0; a < 256; a++) {
      var inv = ginv(a);
      var s = inv ^ 0x63;
      // التحويل الأفيني: كل بت = XOR لخمس بتات من المقلوب مع بت ثابت
      var x = inv, y = 0;
      for (var i = 0; i < 8; i++) {
        var bit = ((x >> i) ^ (x >> ((i + 4) % 8)) ^ (x >> ((i + 5) % 8)) ^
                   (x >> ((i + 6) % 8)) ^ (x >> ((i + 7) % 8)) ^ (0x63 >> i)) & 1;
        y |= bit << i;
      }
      SBOX[a] = y;
      INV_SBOX[y] = a;
    }
  })();

  // توسيع المفتاح: من المفتاح الأصلي لـ 11 مفتاح جولة (AES-128)
  // أو 13 (192) أو 15 (256). كل كلمة 4 بايت، والـ Rcon بيتضاعف كل مرة.
  function aesExpand(key) {
    var nk = key.length / 4, nr = nk + 6;
    var total = 4 * (nr + 1);
    var w = new Uint8Array(total * 4);
    w.set(key);
    var rcon = 1;
    for (var i = nk; i < total; i++) {
      var t = [w[(i - 1) * 4], w[(i - 1) * 4 + 1], w[(i - 1) * 4 + 2], w[(i - 1) * 4 + 3]];
      if (i % nk === 0) {
        t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]];
        rcon = gmul(rcon, 2);
      } else if (nk > 6 && i % nk === 4) {
        t = [SBOX[t[0]], SBOX[t[1]], SBOX[t[2]], SBOX[t[3]]];
      }
      for (var j = 0; j < 4; j++) w[i * 4 + j] = w[(i - nk) * 4 + j] ^ t[j];
    }
    return { w: w, nr: nr, nk: nk };
  }

  // بايتات الحالة 16 بترتيب الأعمدة (عمود 0 = بايتات 0..3) زي معيار FIPS-197
  function addRoundKey(s, ks, r) {
    for (var i = 0; i < 16; i++) s[i] ^= ks.w[r * 16 + i];
  }
  function subBytes(s, box) {
    for (var i = 0; i < 16; i++) s[i] = box[s[i]];
  }
  // إزاحة الصفوف: الصف r بيتزحزح لليسار r خطوة
  function shiftRows(s) {
    var t = s.slice();
    for (var r = 1; r < 4; r++)
      for (var c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
  }
  function invShiftRows(s) {
    var t = s.slice();
    for (var r = 1; r < 4; r++)
      for (var c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c - r + 4) % 4)];
  }
  // خلط الأعمدة: كل عمود بيتضرب في مصفوفة ثابتة على GF(2^8)
  function mixColumns(s) {
    for (var c = 0; c < 4; c++) {
      var i = 4 * c, a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
      s[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
      s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
      s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
      s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    }
  }
  function invMixColumns(s) {
    for (var c = 0; c < 4; c++) {
      var i = 4 * c, a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
      s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
      s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
      s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
      s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
  }
  // تشفير بلوك واحد (16 بايت) — بترجع الحالة النهائية كنسخة جديدة
  function aesEncryptBlock(ks, block) {
    var s = block.slice(0, 16);
    addRoundKey(s, ks, 0);
    for (var r = 1; r <= ks.nr; r++) {
      subBytes(s, SBOX); shiftRows(s);
      if (r !== ks.nr) mixColumns(s);
      addRoundKey(s, ks, r);
    }
    return s;
  }
  // فك تشفير بلوك واحد — نفس الخطوات بترتيب معاكس
  function aesDecryptBlock(ks, block) {
    var s = block.slice(0, 16);
    addRoundKey(s, ks, ks.nr);
    for (var r = ks.nr - 1; r >= 0; r--) {
      invShiftRows(s); subBytes(s, INV_SBOX); addRoundKey(s, ks, r);
      if (r !== 0) invMixColumns(s);
    }
    return s;
  }
  // اختصار: تشفير بلوك بمفتاح خام
  function aesBlock(key, block) { return aesEncryptBlock(aesExpand(key), block); }

  /* ------------------------- 4) حشو PKCS#7 ------------------------- */
  // الحشو بيضيف N بايت قيمتها N لحد ما الطول يبقى مضاعف 16.
  // لو الطول مضاعف أصلًا بنضيف بلوك كامل قيمته 16 (عشان الفك يبقى unambiguous).
  function pad7(b) {
    var n = 16 - (b.length % 16);
    var out = b.slice();
    for (var i = 0; i < n; i++) out.push(n);
    return out;
  }
  // فك الحشو: بنتحقق من آخر بايت ومن تكراره. الفشل هنا هو أساس هجوم
  // padding oracle (المحطة 63).
  function unpad7(b) {
    if (!b.length) return { ok: false, data: b, pad: 0 };
    var n = b[b.length - 1];
    if (n < 1 || n > 16 || n > b.length) return { ok: false, data: b, pad: n };
    for (var i = b.length - n; i < b.length; i++) if (b[i] !== n) return { ok: false, data: b, pad: n };
    return { ok: true, data: b.slice(0, b.length - n), pad: n };
  }

  /* ------------------------- 5) أوضاع التشغيل ------------------------- */

  // CBC: كل بلوك بيتشفر بعد XOR مع البلوك المشفّر السابق.
  // IV عشوائي لازم لكل رسالة، وإلا نفس النص بيدّي نفس الشفرة.
  function cbcEncrypt(key, iv, plain) {
    var ks = aesExpand(key), prev = iv.slice(0, 16), out = [], data = pad7(plain), i;
    for (i = 0; i < data.length; i += 16) {
      prev = aesEncryptBlock(ks, xor(data.slice(i, i + 16), prev));
      for (var j = 0; j < 16; j++) out.push(prev[j]);
    }
    return out;
  }
  function cbcDecrypt(key, iv, ct) {
    var ks = aesExpand(key), prev = iv.slice(0, 16), out = [], i, j;
    for (i = 0; i < ct.length; i += 16) {
      var blk = ct.slice(i, i + 16);
      var dec = aesDecryptBlock(ks, blk);
      for (j = 0; j < 16; j++) out.push(dec[j] ^ prev[j]);
      prev = blk;
    }
    return out;
  }
  // CTR: بنشفر عدّاد متزايد ونستخدم الناتج كـ keystream للـ XOR.
  // التشفير والفك نفس العملية. مفيش حشو، والطول زي ما هو.
  function ctrCrypt(key, nonce, data, startCounter) {
    var ks = aesExpand(key), out = [], ctr = (startCounter == null ? 0 : startCounter), i;
    for (i = 0; i < data.length; i += 16) {
      var block = nonce.slice(0, 12).concat([
        (ctr >>> 24) & 255, (ctr >>> 16) & 255, (ctr >>> 8) & 255, ctr & 255
      ]);
      var stream = aesEncryptBlock(ks, block);
      for (var j = 0; j < 16 && i + j < data.length; j++) out.push(data[i + j] ^ stream[j]);
      ctr = (ctr + 1) >>> 0;
    }
    return out;
  }

  /* ---------------------------- 6) GCM ---------------------------- */
  // ضرب في GF(2^128) لـ GHASH: نفس فكرة GF(2^8) بس على 128 بت،
  // والمعامل x^128 + x^7 + x^2 + x + 1 (بنختزله بـ 0xE1 في البايت الأول).
  function ghashMul(X, H) {
    var Z = zeros(16), V = H.slice(0, 16), i, j;
    for (i = 0; i < 128; i++) {
      if ((X[i >> 3] >> (7 - (i & 7))) & 1) for (j = 0; j < 16; j++) Z[j] ^= V[j];
      var lsb = V[15] & 1;
      for (j = 15; j > 0; j--) V[j] = ((V[j] >> 1) | ((V[j - 1] & 1) << 7)) & 0xff;
      V[0] = (V[0] >> 1) & 0xff;
      if (lsb) V[0] ^= 0xe1;
    }
    return Z;
  }
  // GHASH: تجميع كل البلوكات (بيانات إضافية ثم الشفرة) ثم بلوك الأطوال بالبت
  function ghash(H, aad, ct) {
    var Y = zeros(16), i, j, blk;
    function feed(arr) {
      for (var k = 0; k < arr.length; k += 16) {
        blk = arr.slice(k, k + 16);
        while (blk.length < 16) blk.push(0);
        for (var m = 0; m < 16; m++) Y[m] ^= blk[m];
        Y = ghashMul(Y, H);
      }
    }
    feed(aad || []);
    feed(ct || []);
    var len = zeros(16), a = (aad || []).length * 8, c = (ct || []).length * 8;
    // آخر 8 بايت = طول الشفرة بالبت، الـ 8 اللي قبلهم = طول البيانات الإضافية
    // كل طول 64 بت: البايتات 0..7 للبيانات الإضافية و8..15 للشفرة،
    // والـ 32 بت السفلية في آخر 4 بايت من كل حقل.
    for (i = 0; i < 4; i++) { len[12 + i] = (c >>> (24 - 8 * i)) & 255; len[4 + i] = (a >>> (24 - 8 * i)) & 255; }
    for (j = 0; j < 16; j++) Y[j] ^= len[j];
    return ghashMul(Y, H);
  }
  function inc32(b) {
    for (var i = 15; i >= 12; i--) { b[i] = (b[i] + 1) & 0xff; if (b[i]) break; }
    return b;
  }
  // تشفير GCM: تشفير CTR + وسم مصادقة (tag) من GHASH.
  // الوسم بيكشف أي تعديل في الشفرة أو البيانات الإضافية.
  function gcmEncrypt(key, iv, plain, aad) {
    var ks = aesExpand(key);
    var H = aesEncryptBlock(ks, zeros(16));
    var J0;
    if (iv.length === 12) J0 = iv.concat([0, 0, 0, 1]);
    else { J0 = ghash(H, [], iv).slice(); }
    var ctr = J0.slice(), out = [], i, j;
    for (i = 0; i < plain.length; i += 16) {
      inc32(ctr);
      var stream = aesEncryptBlock(ks, ctr);
      for (j = 0; j < 16 && i + j < plain.length; j++) out.push(plain[i + j] ^ stream[j]);
    }
    var S = ghash(H, aad || [], out);
    var E0 = aesEncryptBlock(ks, J0);
    var tag = [];
    for (i = 0; i < 16; i++) tag.push(E0[i] ^ S[i]);
    return { ct: out, tag: tag, H: H, J0: J0 };
  }
  // فك GCM: بنعيد حساب الوسم ونقارنه بزمن ثابت قبل ما نرجّع النص
  function gcmDecrypt(key, iv, ct, tag, aad) {
    var ks = aesExpand(key);
    var H = aesEncryptBlock(ks, zeros(16));
    var J0 = iv.length === 12 ? iv.concat([0, 0, 0, 1]) : ghash(H, [], iv).slice();
    var S = ghash(H, aad || [], ct);
    var E0 = aesEncryptBlock(ks, J0), want = [], i;
    for (i = 0; i < 16; i++) want.push(E0[i] ^ S[i]);
    if (!ctEqual(want, tag)) return { ok: false, data: [] };
    var ctr = J0.slice(), out = [], j;
    for (i = 0; i < ct.length; i += 16) {
      inc32(ctr);
      var stream = aesEncryptBlock(ks, ctr);
      for (j = 0; j < 16 && i + j < ct.length; j++) out.push(ct[i + j] ^ stream[j]);
    }
    return { ok: true, data: out };
  }

  /* ------------------------- 7) تشفير تيار ------------------------- */
  // ChaCha20: دالة ربع دورة (quarter round) بتخلط 4 كلمات، و20 دورة بتولّد
  // 64 بايت keystream. المستخدمة في TLS 1.3 وWireGuard.
  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function qr(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
  }
  function chachaBlock(key, counter, nonce) {
    var st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
    var k = [], i;
    for (i = 0; i < 8; i++) k.push((key[4 * i] | (key[4 * i + 1] << 8) | (key[4 * i + 2] << 16) | (key[4 * i + 3] << 24)) >>> 0);
    var n = [];
    for (i = 0; i < 3; i++) n.push((nonce[4 * i] | (nonce[4 * i + 1] << 8) | (nonce[4 * i + 2] << 16) | (nonce[4 * i + 3] << 24)) >>> 0);
    st = st.concat(k, [counter >>> 0], n);
    var w = st.slice(), r;
    for (r = 0; r < 10; r++) {
      qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15);
      qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14);
    }
    var out = [];
    for (i = 0; i < 16; i++) {
      var v = (w[i] + st[i]) >>> 0;
      out.push(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
    }
    return out;
  }
  function chacha20(key, nonce, data, counter) {
    var out = [], c = counter || 0, i, j;
    for (i = 0; i < data.length; i += 64) {
      var ks = chachaBlock(key, c++, nonce);
      for (j = 0; j < 64 && i + j < data.length; j++) out.push(data[i + j] ^ ks[j]);
    }
    return out;
  }

  return {
    utf8: utf8, fromUtf8: fromUtf8, hex: hex, unhex: unhex, b64: b64, unb64: unb64,
    xor: xor, concat: concat, rand: rand, ctEqual: ctEqual, zeros: zeros, bytesOf: bytesOf,
    gmul: gmul, ginv: ginv, SBOX: SBOX, INV_SBOX: INV_SBOX,
    aesExpand: aesExpand, aesEncryptBlock: aesEncryptBlock, aesDecryptBlock: aesDecryptBlock, aesBlock: aesBlock,
    pad7: pad7, unpad7: unpad7,
    cbcEncrypt: cbcEncrypt, cbcDecrypt: cbcDecrypt, ctrCrypt: ctrCrypt,
    ghash: ghash, ghashMul: ghashMul, gcmEncrypt: gcmEncrypt, gcmDecrypt: gcmDecrypt,
    chachaBlock: chachaBlock, chacha20: chacha20
  };
})();
