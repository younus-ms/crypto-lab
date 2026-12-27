# دليل الكود — مختبر التشفير

## الشكل العام

```
Crypto-Lab.html        ← الملف النهائي (يُبنى، لا يُحرَّر يدويًا)
build.mjs              ← الدمج: template + styles + المكتبات + المحطات
template.html          ← القالب (عناصر نائبة تُستبدل وقت البناء)
styles.css             ← كل التنسيقات
core.js                ← المحرّك: التوجيه، اللغة، المكوّنات، لوحة الرسم
crypto-lib.js          ← البايتات، GF(2^8)، AES، أوضاع التشغيل، ChaCha20
crypto-hash.js         ← SHA-256، SHA-1، HMAC، HKDF، PBKDF2، scrypt
crypto-argon.js        ← BLAKE2b، Argon2id، Poly1305
crypto-pk.js           ← BigInt، RSA، DH، P-256، Shamir، Schnorr، MT19937
crypto-ui.js           ← أدوات رسم/جداول/سجل مشتركة
station-NNN-*.js       ← محطة واحدة لكل ملف
mkreadme.py            ← يولّد جدول README من ملفات المحطات
```

## البناء

```bash
node build.mjs      # → Crypto-Lab.html
```

الترتيب مهم: المكتبات أولًا (لأن المحطات بتستخدم `CR` و`CU`)، ثم `core.js` (يعرّف `LAB`)، ثم المحطات (تسجّل نفسها بـ `LAB.define`).

## بنية المحطة

```js
LAB.define({
  id: 'slug', num: 12, category: 'symmetric',
  icon: '<svg …>',                       // أيقونة 24×24
  title: { ar: '…', en: '…' },
  subtitle: { ar: '…', en: '…' },
  card: { ar: '…', en: '…' },            // سطر الفهرس
  fact: { ar: '…', en: '…' },            // الشرح العلمي
  tryThis: { ar: '…', en: '…' },         // اقتراح تجربة
  schematic: true,                       // هل الرسم توضيحي؟
  source: { label: '…', url: '…' },
  init: function (api) {
    var st = api.stage({ ratio: 0.5 });        // لوحة الرسم
    var m = api.metric({ label: { ar: '…', en: '…' } });
    api.ui.slider(api.panel, { … });           // منزلق
    api.ui.text(api.panel, { … });             // حقل نص
    api.ui.segmented(api.panel, { … });        // أزرار اختيار
    CU.action(api.panel, 'اكسر', function () { … }, 'danger');   // زر إجراء
    api.setTakeaway('…');
    api.anim(function () { draw(); });
  }
});
```

## قواعد ثابتة

1. **كل رقم من تنفيذ فعلي.** مفيش قيم مكتوبة بخط اليد للعرض.
2. **التبسيط مكتوب.** أي معامل مصغّر يتذكر في نص المحطة وفي `SOURCES.md`.
3. **تعليقات عربية** على كل دالة وكل بلوك بيعمل شغل حقيقي.
4. **الأمان:** المختبر تعليمي؛ التنفيذ مش مقاوم لهجمات التوقيت، ومش مخصص لأي استخدام حقيقي.
5. **اللغة:** كل نص ظاهر لازم يكون `{ar, en}` أو عبر `api.t(ar, en)`.
