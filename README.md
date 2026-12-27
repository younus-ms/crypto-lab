# مختبر التشفير · Cryptography Lab

مئة محطة تشفير تفاعلية: بتشفّر بنفسك، بتشوف البايتات والجولات والحالة بتتغيّر على الشاشة، وفي محطات الهجوم بتعمل الكسر بإيدك. الخوارزميات كلها مكتوبة من الصفر جوه الملف — AES، SHA-256، HMAC، PBKDF2، scrypt، Argon2id، ChaCha20، RSA، Diffie-Hellman، ECDH/ECDSA على P-256، Shamir، Schnorr — ومفيش أي مكتبة خارجية ولا اتصال بالإنترنت.

A hundred interactive cryptography stations: you encrypt, watch bytes, rounds and state change live, and in the attack stations you perform the break yourself. Every algorithm is implemented from scratch inside the file — AES, SHA-256, HMAC, PBKDF2, scrypt, Argon2id, ChaCha20, RSA, Diffie-Hellman, ECDH/ECDSA on P-256, Shamir, Schnorr — with no external library and no network.

---

## التشغيل · Running it

افتح `Crypto-Lab.html` بالدبل كليك في أي متصفح حديث (Chrome, Edge, Firefox, Safari). مفيش تثبيت، مفيش سيرفر، مفيش إنترنت. الملف واحد وينفع على فلاشة.

Double-click `Crypto-Lab.html` in any modern browser. No install, no server, no internet: one file you can carry on a USB stick.

**اللغة · Language:** زر `عربي / EN` فوق، وزر ⚙ بيحدد **اللغة الافتراضية** على الجهاز (بتُحفظ في المتصفح)، وينفع كمان `?lang=ar` أو `?lang=en` في الرابط. الافتراضي عند أول تشغيل: العربية.

**التنقّل · Navigation:** الفهرس فيه بحث وفلترة بالتصنيف، وشريط الأرقام فوق، وأسهم الكيبورد بين المحطات.

**المصادر · Sources:** كل محطة مكتوب تحتها المعيار أو الورقة اللي بتتبعها، والتفاصيل في `SOURCES.md` مع أي تبسيط مقصود.

---

## المحطات · The stations

| # | المحطة | Station |
|---|--------|---------|
| 1 | شيفرة قيصر: مفتاح من 26 احتمال | Caesar cipher: a keyspace of 26 |
| 2 | تحليل التكرار: الشيفرة البديلة بتنهار | Frequency analysis breaks a substitution cipher |
| 3 | ڤيجينير: مفتاح متكرر بيتكسر بالكولونات | Vigenère: a repeating key breaks into columns |
| 4 | أُحادية الاستخدام: آمنة… لو استُخدمت مرة واحدة | One-time pad: safe only if used once |
| 5 | بلايفير: التشفير بحرفين مش حرف | Playfair: encrypt two letters at a time |
| 6 | هيل: تشفير بالضرب في مصفوفة | Hill cipher: encryption as matrix multiplication |
| 7 | سياج السكة: إعادة ترتيب مش استبدال | Rail fence: reordering, not substituting |
| 8 | تبديل الأعمدة: ترتيب بالمفتاح | Columnar transposition: order by keyword |
| 9 | إنجما: دوّارات بتدور كل ضغطة | Enigma: rotors that move on every key |
| 10 | Base64 ترميز مش تشفير | Base64 is encoding, not encryption |
| 11 | AES: عشر جولات على 16 بايت | AES: ten rounds over sixteen bytes |
| 12 | جدول S-box: مقلوب في GF(2⁸) + تحويل أفيني | The S-box: an inverse in GF(2⁸) plus an affine map |
| 13 | خلط الأعمدة: بايت واحد يعدّي على عمود | MixColumns: one byte spreads across a column |
| 14 | توسيع المفتاح: 16 بايت بتولّد 176 | Key schedule: 16 bytes become 176 |
| 15 | ECB: نفس البلوك بيدّي نفس الشفرة | ECB: identical blocks give identical ciphertext |
| 16 | CBC: كل بلوك بيعتمد على اللي قبله | CBC: every block depends on the one before |
| 17 | CTR: بنشفر عدّاد ونستخدم الناتج | CTR: encrypt a counter, XOR the output |
| 18 | GCM: تشفير ومصادقة في خطوة | GCM: encryption and authentication together |
| 19 | ChaCha20: خلط بكلمات 32 بت | ChaCha20: mixing with 32-bit words |
| 20 | الحشو: البلوك لازم يكتمل | Padding: a block must be full |
| 21 | شبكة فيستل: نفس الدالة للتشفير والفك | A Feistel network: one function, both directions |
| 22 | 2DES مش ضعف المفتاح: التلاقي في المنتصف | 2DES is not double the security: meet in the middle |
| 23 | طول المفتاح: الرقم اللي بيحدد التكلفة | Key length: the number that sets the cost |
| 24 | قلب بت في CBC: تعديل النص بدون المفتاح | CBC bit-flipping: editing plaintext without the key |
| 25 | إعادة استخدام الـ IV: البلوكات بتتكلم | IV reuse: the blocks start talking |
| 26 | CTR قابل للتعديل: نفس البت، نفس المكان | CTR is malleable: same bit, same place |
| 27 | العدّاد بيلف: أول لفة = آخر لفة | Counter wrap: the first lap meets the last |
| 28 | تأثير الانهيار: بت واحد يغيّر النص كله | Avalanche: one bit changes everything |
| 29 | بلوك 64 بت بيكسر بالحجم: Sweet32 | A 64-bit block breaks with volume: Sweet32 |
| 30 | السرعة الحقيقية: AES-GCM مقابل ChaCha20 | Real speed: AES-GCM against ChaCha20 |
| 31 | أوراكل الحشو: تفك الرسالة بايت بايت | Padding oracle: decrypt it byte by byte |
| 32 | تمديد الطول: MAC من H(سرّ ‖ رسالة) | Length extension: a MAC built as H(secret ‖ message) |
| 33 | جدول التجزئة الجاهز مقابل الملح | A precomputed table versus salt |
| 34 | رجل في المنتصف: DH بدون مصادقة | Man in the middle: DH without authentication |
| 35 | ميزانية الـnonce: متى بتخلص العشوائية؟ | Nonce budget: when randomness runs out |
| 36 | بناء مفتاح RSA من عددين أوليين | Building an RSA key from two primes |
| 37 | RSA الخام: الضرب بيضرب الرسالة | Textbook RSA: multiplying the ciphertext multiplies the message |
| 38 | حشو RSA: ليه الرسالة نفسها لازم تطلع مختلفة | RSA padding: why the same message must encrypt differently |
| 39 | التوقيع: التحقق لازم يفحص الشكل مش الحساب | Signatures: verification must check the shape, not just the arithmetic |
| 40 | تبادل المفاتيح: خلط ألوان بالأرقام | Key exchange: mixing colours with numbers |
| 41 | المنحنيات الإهليلجية: نفس التبادل على منحنى | Elliptic curves: the same exchange on a curve |
| 42 | التوقيع على منحنى: ECDSA خطوة بخطوة | Signing on a curve: ECDSA step by step |
| 43 | nonce اتكرر مرة واحدة: المفتاح الخاص بيسقط | One repeated nonce and the private key falls out |
| 44 | تقسيم السرّ: 3 من 5 يفتحوا، 2 ما يفتحوش | Secret sharing: any 3 of 5 open it, 2 do not |
| 45 | إثبات إنك تعرف السرّ بدون ما تقوله | Proving you know a secret without saying it |
| 46 | التعهّد: تخبّي قرار وتكشفه بعدين | Commitments: hide a choice, reveal it later |
| 47 | الشهادة: هوية موقّعة، مش مجرد اسم | A certificate: a signed identity, not just a name |
| 48 | سلسلة الشهادات: كل حلقة بتوقّع اللي بعدها | The certificate chain: each link signs the next |
| 49 | مصافحة TLS 1.3: رسالتان ومفاتيح جاهزة | The TLS 1.3 handshake: two messages, keys ready |
| 50 | ربط المحادثة والسرّية الأمامية | Binding the conversation and forward secrecy |
| 51 | JWT: تلات أجزاء، وقرار واحد خطير | JWT: three parts and one dangerous decision |
| 52 | خلط الخوارزميات: مفتاح عام بيتحوّل لسرّ | Algorithm confusion: a public key becomes a secret |
| 53 | HMAC: ليه هاشين أحسن من هاش | HMAC: why two hashes beat one |
| 54 | HKDF: من سرّ واحد لمفاتيح كتير | HKDF: one secret, many keys |
| 55 | PBKDF2: بطء متعمّد | PBKDF2: deliberate slowness |
| 56 | scrypt: الذاكرة هي التكلفة | scrypt: memory is the cost |
| 57 | سجل كلمة السر: تخزين، تحقّق، وترقية | The password record: store, verify, upgrade |
| 58 | عشوائي ولا شبه عشوائي؟ | Random, or pseudo-random? |
| 59 | استرجاع حالة Mersenne Twister | Recovering the Mersenne Twister state |
| 60 | بذرة ٣٢ بت = مفتاح مكشوف | A 32-bit seed is an exposed key |
| 61 | حالة المولّد: تقدّم ومفيش رجوع | Generator state: forward only |
| 62 | عامل مشترك: مفتاحان بيتكسرا مع بعض | A shared factor breaks two keys at once |
| 63 | تسريب بالوقت: المقارنة اللي بتقف بدري | Timing leak: the comparison that stops early |
| 64 | المقارنة ثابتة الزمن | Constant-time comparison |
| 65 | الضغط قبل التشفير بيسرّب | Compressing before encrypting leaks |
| 66 | التشفير ثم المصادقة — ولا العكس؟ | Encrypt-then-MAC, or MAC-then-encrypt? |
| 67 | البيانات المرتبطة: الوسم بيلزم الرسالة بسياقها | Associated data: the tag binds a message to its context |
| 68 | تدوير المفاتيح: من غير إعادة تشفير كل حاجة | Key rotation without re-encrypting everything |
| 69 | إعادة الإرسال: رسالة صحيحة مرتين | Replay: a valid message, sent twice |
| 70 | هجوم التخفيض: خلي الضحية تختار الأضعف | Downgrade: make the victim pick the weaker option |
| 71 | الرموز المؤقتة: TOTP من جوّه | One-time codes: TOTP from the inside |
| 72 | التوقيع مربوط بالموقع | Signatures bound to a site |
| 73 | شجرة ميركل: إثبات سجل واحد بلا الباقي | Merkle tree: prove one record without the rest |
| 74 | شور: التحليل بقى إيجاد دورة | Shor: factoring becomes period finding |
| 75 | جروفر: البحث في √N بدل N | Grover: search in √N instead of N |
| 76 | Kyber (ML-KEM): ضوضاء صغيرة بتكسر الجبر الخطي | Kyber (ML-KEM): small noise breaks linear algebra |
| 77 | Dilithium (ML-DSA): توقيع على شبكة | Dilithium (ML-DSA): a signature on a lattice |
| 78 | التبادل الهجين: كلاسيكي + كمي في مفتاح واحد | Hybrid exchange: classical + post-quantum in one key |
| 79 | التحقق من الشهادة: ست شروط، مش توقيع واحد | Certificate checks: six conditions, not one signature |
| 80 | 0-RTT: بيانات مبكرة بتتكرر | 0-RTT: early data can be replayed |
| 81 | Argon2: التكلفة في الذاكرة مش في الوقت | Argon2: the cost lives in memory, not just time |
| 82 | توقيع لامبورت: مفتاح بيتحرق بعد توقيعين | Lamport signature: a key that burns after two signatures |
| 83 | HOTP: عدّاد، مش ساعة | HOTP: a counter, not a clock |
| 84 | حدّ عيد الميلاد: التصادم بنص الطول | The birthday bound: collisions at half the length |
| 85 | التوقيع الأعمى: البنك يوقّع ولا يعرف على إيه | Blind signature: the bank signs without seeing what |
| 86 | تقسيم سرّ يمكن التحقق منه: الشريك الغشّاش بينكشف | Verifiable secret sharing: a cheating share shows itself |
| 87 | إعادة استخدام nonce: تشفيران بنفس التدفق | Nonce reuse: two ciphertexts on one keystream |
| 88 | SPAKE2: كلمة سر بتتفق على مفتاح من غير ما تتبعت | SPAKE2: a password agrees on a key without being sent |
| 89 | تعهّد بيدرسن: يجمع من غير ما يكشف | Pedersen commitment: adds without revealing |
| 90 | DKIM: توقيع البريد على السلك | DKIM: a signature that rides with the email |
| 91 | سجلات الشفافية: شهادة مخفية بتبان | Transparency logs: a hidden certificate shows up |
| 92 | سلامة المحتوى: الصفحة ترفض الملف اللي اتغيّر | Subresource integrity: the page refuses a changed file |
| 93 | السقّاطة المزدوجة: مفتاح بيتغيّر كل رسالة | The double ratchet: a key that changes every message |
| 94 | إثبات حالة الجهاز: القياس الموقّع | Device attestation: a signed measurement |
| 95 | الإبطال: قائمة ولا استعلام؟ | Revocation: a list or a query? |
| 96 | خلط العشوائية: مصدر واحد سليم بيكفي | Mixing entropy: one healthy source is enough |
| 97 | بتات الأمان: الرقم اللي بيقارن الخوارزميات | Bits of security: the number that compares algorithms |
| 98 | توقيع 2 من 3: المحفظة اللي محتاجة اتفاق | 2-of-3 signing: the wallet that needs agreement |
| 99 | لوحة القرار: تختار إيه ولإيه | The decision board: what to pick and why |
| 100 | الخريطة: المية محطة اللي بنيتها | The map: the hundred stations you built |

التصنيفات · Categories:

- **التشفير الكلاسيكي** / Classical ciphers
- **التشفير المتماثل** / Symmetric & AES
- **المفتاح العام** / Public key
- **التجزئة وكلمات السر** / Hashing & passwords
- **الهجمات** / Attacks
- **البروتوكولات** / Protocols & systems

عدد المحطات المنفَّذة الآن: **100**.

## ملفات المصدر · Source files

- `core.js` — المحرّك: التوجيه، اللغة، المكوّنات، لوحة الرسم.
- `crypto-lib.js` — البايتات، GF(2^8)، AES (توسيع المفتاح، الجولات، CBC/CTR/GCM)، ChaCha20.
- `crypto-hash.js` — SHA-256، SHA-1، HMAC، HKDF، PBKDF2، scrypt.
- `crypto-argon.js` — BLAKE2b، Argon2id، Poly1305.
- `crypto-pk.js` — حساب BigInt، RSA، Diffie-Hellman، P-256 (ECDH/ECDSA)، Shamir، Schnorr، MT19937.
- `crypto-ui.js` — أدوات الرسم والجداول والسجل المشتركة.
- `station-NNN-*.js` — محطة واحدة لكل ملف.
- `build.mjs` — يدمج كل ما سبق في `Crypto-Lab.html`.
- `docs/CODE-GUIDE.ar.md` و`docs/CODE-GUIDE.en.md` — دليل الكود بالعربي والإنجليزي.

## ملاحظات أمانة · Honesty notes

- بعض المحطات بتستخدم معاملات مصغّرة للعرض (مفاتيح RSA صغيرة، ذاكرة Argon2 بالكيلوبايت) — ومكتوب ده جوه المحطة وفي `SOURCES.md`.
- المختبر أداة تعليم: **ما ينفعش** يستخدم كتشفير في أي نظام حقيقي. تنفيذ الجافاسكريبت مش مقاوم لهجمات التوقيت، والمفاتيح بتتولد بـ `crypto.getRandomValues` أو عشوائية تعليمية حسب المحطة.

---

## التشغيل على لينكس · Running on Linux

```bash
./run.sh        # يقدّم الملف على http://localhost:8000 ويطبع الرابط
```
أو افتح `Crypto-Lab.html` بالنقر المزدوج: نفس الملف يعمل بدون سيرفر وبدون إنترنت.
الخطوات على ويندوز فوق زي ما هي؛ لينكس محتاج بس `python3` (موجود في أي توزيعة).

![تشغيل المعمل على لينكس · the lab running on Linux](screenshot-linux.png)

### ما تم التحقق منه · What was verified

- بُني الملف واتفتح في Chrome (headless) على لينكس في ٢٧ ديسمبر ٢٠٢٦: الصفحة اترسمت، ومفيش أخطاء JavaScript في الـ console.
- `run.sh` اتجرّب على لينكس وقدّم الصفحة برد 200.
- الصورة أعلاه لقطة من التشغيل الفعلي، مش رسم توضيحي.
- لم يُجرَّب على ويندوز في الجولة دي؛ خطوات ويندوز فوق متوثّقة من قبل.

Verified on Linux on 27 December 2026: the file was built and opened in headless Chrome with no JavaScript
console errors, `run.sh` served the page over HTTP (200), and the screenshot above comes from that run. It was
not re-tested on Windows in this pass; the Windows steps above are the earlier documented ones.
