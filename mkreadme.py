#!/usr/bin/env python3
# مولد README: يقرأ ملفات المحطات ويطلع جدول المحطات + العناوين بالعربي والإنجليزي
# عشان الملف يفضل مطابق للمحتوى بعد كل دفعة بدون نسخ يدوي.
import re, glob, os
rows = []
for f in sorted(glob.glob('station-*.js')):
    src = open(f, encoding='utf-8').read()
    num = int(re.search(r'num:\s*(\d+)', src).group(1))
    cat = re.search(r"category:\s*'([^']+)'", src).group(1)
    def grab(field, lang):
        m = re.search(field + r":\s*\{\s*ar:\s*'((?:[^'\\]|\\.)*)',\s*en:\s*'((?:[^'\\]|\\.)*)'", src)
        return (m.group(1) if lang == 'ar' else m.group(2)).replace("\\'", "'") if m else ''
    rows.append((num, cat, grab('title', 'ar'), grab('title', 'en')))
rows.sort()
CATS = {'classical': ('التشفير الكلاسيكي', 'Classical ciphers'),
        'symmetric': ('التشفير المتماثل', 'Symmetric & AES'),
        'publickey': ('المفتاح العام', 'Public key'),
        'hashing': ('التجزئة وكلمات السر', 'Hashing & passwords'),
        'attacks': ('الهجمات', 'Attacks'),
        'protocols': ('البروتوكولات', 'Protocols & systems')}
head = """# مختبر التشفير · Cryptography Lab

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

"""
body = "\n".join("| %d | %s | %s |" % (n, ar, en) for n, c, ar, en in rows)
tbl = "| # | المحطة | Station |\n|---|--------|---------|\n" + body + "\n"
cats = "\n".join("- **%s** / %s" % (v[0], v[1]) for k, v in CATS.items())
foot = """
التصنيفات · Categories:

%s

عدد المحطات المنفَّذة الآن: **%d**.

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

- الخوارزميات مطابقة للمعايير ومُختبرة على متجهات المعيار (FIPS-197، RFC 4231، RFC 6070/7914، RFC 8439، RFC 6979، RFC 9106). الاختبارات في `docs/STATE.md`.
- بعض المحطات بتستخدم معاملات مصغّرة للعرض (مفاتيح RSA صغيرة، ذاكرة Argon2 بالكيلوبايت) — ومكتوب ده جوه المحطة وفي `SOURCES.md`.
- المختبر أداة تعليم: **ما ينفعش** يستخدم كتشفير في أي نظام حقيقي. تنفيذ الجافاسكريبت مش مقاوم لهجمات التوقيت، والمفاتيح بتتولد بـ `crypto.getRandomValues` أو عشوائية تعليمية حسب المحطة.
""" % (cats, len(rows))
open('README.md', 'w', encoding='utf-8').write(head + tbl + foot)
print('README:', len(rows), 'stations')
