// ==========================================================================
// مختبر التشفير — المكتبة الأساسية (الجزء 4): المفتاح العام والأدوات
// Cryptography Lab — core library, part 4: public key and helpers
// RSA · Diffie-Hellman · ECDH/ECDSA على P-256 · Shamir · Schnorr · MT19937
// ==========================================================================
(function () {
  'use strict';
  var CR = window.CR;

  /* ------------------------ حساب BigInt المعياري ------------------------ */
  // رفع لأس بالتربيع والضرب: نفس الخوارزمية اللي بتخلي RSA رخيص في التشفير
  // (عدد العمليات = عدد بتات الأس، مش حجمه).
  function modPow(b, e, m) {
    b %= m;
    var r = 1n;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % m;
      e >>= 1n;
      b = (b * b) % m;
    }
    return r;
  }
  // القاسم المشترك الأكبر (إقليدس) — أساس خوارزمية المقلوب
  function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a < 0n ? -a : a; }
  // المقلوب الضربي بالخوارزمية الموسّعة (extended Euclid)
  function modInv(a, m) {
    var m0 = m, y = 0n, x = 1n;
    if (m === 1n) return 0n;
    a = ((a % m) + m) % m;
    while (a > 1n) {
      var q = a / m;
      var t = m;
      m = a % m; a = t;
      t = y; y = x - q * y; x = t;
    }
    if (x < 0n) x += m0;
    return x;
  }
  // اختبار أولية ميلر-رابين: احتمالي لكن الخطأ أقل من 2^-40 مع 20 جولة
  function isProbablePrime(n, rounds) {
    if (n < 2n) return false;
    if (n % 2n === 0n) return n === 2n;
    var d = n - 1n, s = 0n;
    while (d % 2n === 0n) { d /= 2n; s++; }
    for (var i = 0; i < (rounds || 20); i++) {
      var a = 2n + BigInt(Math.floor(Math.random() * 1000)) % (n - 3n);
      var x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      var ok = false;
      for (var r = 1n; r < s; r++) {
        x = (x * x) % n;
        if (x === n - 1n) { ok = true; break; }
      }
      if (!ok) return false;
    }
    return true;
  }
  // توليد عدد أولي عشوائي بعدد بتات محدد (لـ RSA بالمفاتيح الصغيرة في المحطة)
  function randomPrime(bits) {
    for (;;) {
      var n = 1n;
      for (var i = 0; i < bits; i++) n = (n << 1n) | (Math.random() < 0.5 ? 0n : 1n);
      n |= 1n;                                     // لازم فردي
      n |= (1n << BigInt(bits - 1));               // لضمان الطول
      if (isProbablePrime(n)) return n;
    }
  }

  /* ------------------------------- RSA ------------------------------- */
  // بناء مفتاح: n = p·q، φ = (p−1)(q−1)، d = e⁻¹ mod φ.
  // المحطة بتستخدم أعدادًا صغيرة (16–32 بت) عشان الحساب يبان، والقيم حقيقية.
  function rsaKeygen(bits, e) {
    e = e || 65537n;
    var p, q;
    do { p = randomPrime(bits); } while (p % e === 1n);
    do { q = randomPrime(bits); } while (q === p || q % e === 1n);
    var n = p * q, phi = (p - 1n) * (q - 1n);
    var d = modInv(e, phi);
    return { p: p, q: q, n: n, e: e, d: d, phi: phi };
  }
  // تحويل نص/بايتات إلى عدد BigInt والعكس (لازم لتشفير الرسائل)
  function bytesToBig(b) { var n = 0n; for (var i = 0; i < b.length; i++) n = (n << 8n) | BigInt(b[i] & 255); return n; }
  function bigToBytes(n, len) {
    var out = [];
    while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
    if (len) while (out.length < len) out.unshift(0);
    return out;
  }
  // تشفير RSA خام: c = m^e mod n (المحطة بتشرح ليه ده لوحده خطر)
  function rsaRaw(m, e, n) { return modPow(m, e, n); }
  // حشو PKCS#1 v1.5 للتشفير: 00 02 || عشوائي غير صفري || 00 || الرسالة
  function pkcs1Pad(msg, k) {
    if (msg.length > k - 11) return null;
    var ps = [];
    while (ps.length < k - msg.length - 3) {
      var b = Math.floor(Math.random() * 255) + 1;
      ps.push(b);
    }
    return [0, 2].concat(ps, [0], msg);
  }
  // DigestInfo لـ SHA-256 (بادئة ASN.1 القياسية) — تُلصق قبل الهاش في التوقيع
  var SHA256_PREFIX = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
                       0x05, 0x00, 0x04, 0x20];
  function rsaSign(msg, d, n) {
    var h = CR.sha256(CR.utf8(msg));
    var t = SHA256_PREFIX.concat(h);
    var k = Math.ceil(n.toString(2).length / 8);
    // مفتاح أصغر من 51 بايت ما يقدرش يستوعب DigestInfo + الحشو
    if (k < t.length + 11) return null;
    var em = [0, 1].concat(new Array(k - t.length - 3).fill(0xff), [0], t);
    return modPow(bytesToBig(em), d, n);
  }
  function rsaVerify(msg, sig, e, n) {
    var k = Math.ceil(n.toString(2).length / 8);
    var em = bigToBytes(modPow(sig, e, n), k);
    var h = CR.sha256(CR.utf8(msg));
    var t = SHA256_PREFIX.concat(h);
    for (var i = 0; i < t.length; i++) if (em[k - t.length + i] !== t[i]) return false;
    return em[0] === 0 && em[1] === 1;
  }

  /* --------------------------- Diffie-Hellman -------------------------- */
  // مجموعة MODP 2048 بت من RFC 3526 (المجموعة 14) — نفسها المستخدمة في IPsec
  var MODP2048 = BigInt('0x' + [
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74',
    '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437',
    '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED',
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05',
    '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB',
    '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B',
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718',
    '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF'
  ].join(''));
  var MODP_G = 2n;
  // طرف واحد في التبادل: مفتاح سري عشوائي + قيمة علنية
  function dhKeypair(bits) {
    var priv = 0n;
    for (var i = 0; i < (bits || 256); i++) priv = (priv << 1n) | (Math.random() < 0.5 ? 0n : 1n);
    priv |= 1n;
    return { priv: priv, pub: modPow(MODP_G, priv, MODP2048) };
  }
  function dhShared(theirPub, myPriv) { return modPow(theirPub, myPriv, MODP2048); }

  /* ------------------------------ P-256 ------------------------------- */
  // منحنى NIST P-256 (secp256r1): y² = x³ − 3x + b فوق حقل أولي p.
  var P256 = {
    p: BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff'),
    a: BigInt('0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc'),
    b: BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b'),
    n: BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    gx: BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'),
    gy: BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')
  };
  var INF = { inf: true };
  // جمع نقطتين (صيغة أفينية؛ الانقلاب الضربي هو التكلفة الحقيقية)
  function ecAdd(P, Q) {
    if (P.inf) return Q;
    if (Q.inf) return P;
    var p = P256.p;
    if (P.x === Q.x) {
      if ((P.y + Q.y) % p === 0n) return INF;
      return ecDouble(P);
    }
    var l = ((Q.y - P.y) * modInv(Q.x - P.x, p)) % p;
    if (l < 0n) l += p;
    var x = (l * l - P.x - Q.x) % p;
    if (x < 0n) x += p;
    var y = (l * (P.x - x) - P.y) % p;
    if (y < 0n) y += p;
    return { x: x, y: y };
  }
  function ecDouble(P) {
    if (P.inf || P.y === 0n) return INF;
    var p = P256.p;
    var l = ((3n * P.x * P.x + P256.a) * modInv(2n * P.y, p)) % p;
    if (l < 0n) l += p;
    var x = (l * l - 2n * P.x) % p;
    if (x < 0n) x += p;
    var y = (l * (P.x - x) - P.y) % p;
    if (y < 0n) y += p;
    return { x: x, y: y };
  }
  // ضرب نقطة في عدد: double-and-add (نفس فكرة التربيع والضرب)
  function ecMul(k, P) {
    var R = INF, Q = P;
    k = ((k % P256.n) + P256.n) % P256.n;
    while (k > 0n) {
      if (k & 1n) R = ecAdd(R, Q);
      Q = ecDouble(Q);
      k >>= 1n;
    }
    return R;
  }
  function ecG() { return { x: P256.gx, y: P256.gy }; }
  function ecKeypair() {
    var d = 0n;
    for (var i = 0; i < 32; i++) d = (d << 8n) | BigInt(CR.rand(1)[0]);
    d = (d % (P256.n - 1n)) + 1n;
    return { d: d, Q: ecMul(d, ecG()) };
  }
  // ECDH: السرّ المشترك = إحداثي x لنقطة d·Q
  function ecdh(d, Q) { var S = ecMul(d, Q); return S.inf ? 0n : S.x; }

  // ECDSA بتوقيع حتمي (RFC 6979) — نفس الطريقة اللي بتستخدمها البيتكوين
  function bits2int(bytes, qlenBits) {
    var n = bytesToBig(bytes);
    var blen = bytes.length * 8;
    if (blen > qlenBits) n >>= BigInt(blen - qlenBits);
    return n;
  }
  function rfc6979k(d, hashBytes) {
    // DRBG: K = 00.., V = 01.. ثم HMAC-SHA256 على (V || 00 || d || h1)
    var V = new Array(32).fill(1), K = new Array(32).fill(0);
    var x = bigToBytes(d, 32);
    var h = bigToBytes(bits2int(hashBytes, 256), 32);
    K = CR.hmac(K, V.concat([0], x, h));
    V = CR.hmac(K, V);
    K = CR.hmac(K, V.concat([1], x, h));
    V = CR.hmac(K, V);
    for (;;) {
      V = CR.hmac(K, V);
      var k = bits2int(V, 256);
      if (k > 0n && k < P256.n) return k;
      K = CR.hmac(K, V.concat([0]));
      V = CR.hmac(K, V);
    }
  }
  function ecdsaSign(msg, d) {
    var h = CR.sha256(CR.utf8(msg));
    var e = bits2int(h, 256);
    var k = rfc6979k(d, h);
    var R = ecMul(k, ecG());
    var r = R.x % P256.n;
    var s = (modInv(k, P256.n) * (e + r * d)) % P256.n;
    if (s < 0n) s += P256.n;
    return { r: r, s: s, k: k, e: e };
  }
  function ecdsaVerify(msg, sig, Q) {
    var h = CR.sha256(CR.utf8(msg));
    var e = bits2int(h, 256);
    var w = modInv(sig.s, P256.n);
    var u1 = (e * w) % P256.n, u2 = (sig.r * w) % P256.n;
    var X = ecAdd(ecMul(u1, ecG()), ecMul(u2, Q));
    if (X.inf) return false;
    return (X.x % P256.n) === sig.r;
  }

  /* ------------------- مشاركة السرّ (Shamir) فوق GF(256) --------------- */
  // متعددة حدود من الدرجة k−1 فوق حقل GF(2^8) بنفس معامل AES (0x11b).
  // أي k شريحة تعيد بناء السرّ؛ أي k−1 شريحة ما تعطي أي معلومة.
  function shamirSplit(secretBytes, k, n) {
    var shares = [];
    for (var s = 0; s < n; s++) shares.push({ x: s + 1, y: [] });
    for (var i = 0; i < secretBytes.length; i++) {
      var coeffs = [secretBytes[i]];
      for (var c = 1; c < k; c++) coeffs.push(Math.floor(Math.random() * 256));
      for (var j = 0; j < n; j++) {
        var x = j + 1, acc = 0, pow = 1;
        for (var d = 0; d < coeffs.length; d++) { acc ^= CR.gmul(coeffs[d], pow); pow = CR.gmul(pow, x); }
        shares[j].y.push(acc);
      }
    }
    return shares;
  }
  // استرجاع بالاستيفاء اللاجرانجي عند x = 0
  function shamirCombine(shares) {
    var len = shares[0].y.length, out = [];
    for (var i = 0; i < len; i++) {
      var acc = 0;
      for (var j = 0; j < shares.length; j++) {
        var num = 1, den = 1;
        for (var m = 0; m < shares.length; m++) {
          if (m === j) continue;
          num = CR.gmul(num, shares[m].x);
          den = CR.gmul(den, shares[j].x ^ shares[m].x);
        }
        acc ^= CR.gmul(shares[j].y[i], CR.gmul(num, CR.ginv(den)));
      }
      out.push(acc);
    }
    return out;
  }

  /* ------------------------ إثبات صفري المعرفة ------------------------ */
  // Schnorr: المثبت يعرف x حيث y = g^x، ويثبت ذلك بدون ما يكشف x.
  // الالتزام r = g^k، التحدي c، الرد s = k + c·x mod q.
  function schnorrProve(x, secretBits) {
    var q = (MODP2048 - 1n) / 2n;
    var k = 0n;
    for (var i = 0; i < (secretBits || 256); i++) k = (k << 1n) | (Math.random() < 0.5 ? 0n : 1n);
    k = k % q + 1n;
    var y = modPow(MODP_G, x, MODP2048);
    var r = modPow(MODP_G, k, MODP2048);
    var c = bytesToBig(CR.sha256(CR.concat(bigToBytes(y), bigToBytes(r)))) % q;
    var s = (k + c * x) % q;
    return { y: y, r: r, c: c, s: s, k: k };
  }
  function schnorrVerify(y, r, c, s) {
    var q = (MODP2048 - 1n) / 2n;
    var c2 = bytesToBig(CR.sha256(CR.concat(bigToBytes(y), bigToBytes(r)))) % q;
    if (c2 !== c) return false;
    var lhs = modPow(MODP_G, s, MODP2048);
    var rhs = (r * modPow(y, c, MODP2048)) % MODP2048;
    return lhs === rhs;
  }

  /* --------------------- مولّد أرقام ضعيف (MT19937) -------------------- */
  // Mersenne Twister: ممتاز للمحاكاة، كارثة كأداة تشفير — حالته كلها
  // بتتكشف من 624 مخرَجًا (محطة العشوائية).
  function MT19937(seed) {
    var mt = new Uint32Array(624), idx = 624;
    mt[0] = seed >>> 0;
    for (var i = 1; i < 624; i++) mt[i] = (Math.imul(1812433253, mt[i - 1] ^ (mt[i - 1] >>> 30)) + i) >>> 0;
    function gen() {
      for (var k = 0; k < 624; k++) {
        var y = ((mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7fffffff)) >>> 0;
        mt[k] = (mt[(k + 397) % 624] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
      }
      idx = 0;
    }
    function next() {
      if (idx >= 624) gen();
      var y = mt[idx++];
      y ^= y >>> 11;
      y ^= (y << 7) & 0x9d2c5680;
      y ^= (y << 15) & 0xefc60000;
      y ^= y >>> 18;
      return y >>> 0;
    }
    return { next: next, nextBytes: function (n) { var o = []; while (o.length < n) { var v = next(); o.push(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255); } return o.slice(0, n); } };
  }
  // مولّد خطّي بسيط (LCG) — النوع اللي بيتكسر بمجرد ما تعرف 3 مخرجات
  function LCG(seed) {
    var s = BigInt(seed);
    var a = 1103515245n, c = 12345n, m = 2147483648n;
    return function () { s = (a * s + c) % m; return Number(s); };
  }

  /* ---------------------------- أدوات نصية ---------------------------- */
  function b64url(b) { return CR.b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64url(s) { return CR.unb64(String(s).replace(/-/g, '+').replace(/_/g, '/')); }
  // بناء JWT موقّع بـ HMAC-SHA256 (للمحطة: ضعفه في المفتاح أو alg=none)
  function jwtSign(header, payload, secret) {
    var h = b64url(CR.utf8(JSON.stringify(header))) + '.' + b64url(CR.utf8(JSON.stringify(payload)));
    return h + '.' + b64url(CR.hmac(CR.utf8(secret), CR.utf8(h)));
  }
  function jwtVerify(token, secret) {
    var parts = String(token).split('.');
    if (parts.length !== 3) return { ok: false, why: 'shape' };
    var h = parts[0] + '.' + parts[1];
    var want = b64url(CR.hmac(CR.utf8(secret), CR.utf8(h)));
    return { ok: want === parts[2], header: parts[0], payload: parts[1], sig: parts[2] };
  }
  function jwtDecodePart(p) { try { return JSON.parse(CR.fromUtf8(unb64url(p))); } catch (e) { return null; } }

  window.CR = CR = Object.assign(CR, {
    modPow: modPow, gcd: gcd, modInv: modInv, isProbablePrime: isProbablePrime, randomPrime: randomPrime,
    rsaKeygen: rsaKeygen, rsaRaw: rsaRaw, rsaSign: rsaSign, rsaVerify: rsaVerify,
    pkcs1Pad: pkcs1Pad, bytesToBig: bytesToBig, bigToBytes: bigToBytes,
    MODP2048: MODP2048, MODP_G: MODP_G, dhKeypair: dhKeypair, dhShared: dhShared,
    P256: P256, ecAdd: ecAdd, ecDouble: ecDouble, ecMul: ecMul, ecG: ecG, ecKeypair: ecKeypair,
    ecdh: ecdh, ecdsaSign: ecdsaSign, ecdsaVerify: ecdsaVerify,
    shamirSplit: shamirSplit, shamirCombine: shamirCombine,
    schnorrProve: schnorrProve, schnorrVerify: schnorrVerify,
    MT19937: MT19937, LCG: LCG,
    b64url: b64url, unb64url: unb64url, jwtSign: jwtSign, jwtVerify: jwtVerify, jwtDecodePart: jwtDecodePart
  });
})();
