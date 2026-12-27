LAB.define({
  id: 'decide', num: 99, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3v6M12 9l-6 4v8M12 9l6 4v8"/><circle cx="12" cy="3" r="1.2"/></svg>',
  title: { ar: 'لوحة القرار: تختار إيه ولإيه', en: 'The decision board: what to pick and why' },
  subtitle: { ar: 'خاتمة', en: 'Capstone' },
  card: { ar: 'ست حاجات بتتكرر في كل نظام. كل واحدة ليها اختيار صح واختيار شائع غلط. المحطة دي بتجمع الأرقام اللي بتفرق.', en: 'Six needs show up in every system. Each has a right pick and a popular wrong one. This station lines up the numbers that decide it.' },
  fact: {
    ar: 'القرار في التشفير التطبيقي بيتاخد بأربع أسئلة: مين بيشوف البيانات، إيه اللي لازم يثبت، مين بيملك المفتاح، وإيه اللي بيحصل لو المفتاح اتسرق. المحطة دي بتختصر إجابات المحطات اللي فاتت في ست صفوف، وكل رقم فيها محسوب من المعاملات: مساحة الـnonce وحساب عيد الميلاد (محطة 84) لـAES-GCM، وتكلفة الذاكرة والوقت لـArgon2id، وحجم التوقيع من عدد بتات المفتاح، وطول الوسم في HMAC، وعدد تكرارات bcrypt من الأس. الاختيارات الغلط هنا مش «بتشتغل بشكل أضعف» — دي بتشتغل وبعدين تنكسر لاحقًا (nonce متكرر، كلمة مرور مخزّنة بـSHA-256، تحقق توقيع من غير ربط بالرسالة).',
    en: 'Applied cryptography is decided by four questions: who can see the data, what must be proven, who holds the key, and what happens if the key is stolen. This station compresses the previous stations into six rows, and every number is computed from parameters: the nonce space and birthday arithmetic (station 84) for AES-GCM, Argon2id memory and time cost, signature size from key bits, HMAC tag length, and bcrypt iteration count from its cost exponent. The wrong picks here are not "weaker but working" choices; they work and then break later (a repeated nonce, a password stored as SHA-256, a signature checked without binding the message).'
  },
  tryThis: { ar: '<b>جرّب:</b> اختار «تشفير بيانات في السكون» وشوف رقم عيد الميلاد، وبعدين «توقيع» وشوف حجم التوقيع وهو بيكبر مع المفتاح.', en: '<b>Try this:</b> pick "encrypt data at rest" and read the birthday number, then "signature" and watch the signature size grow with the key.' },
  schematic: false,
  source: { label: 'NIST SP 800-38D (GCM nonce limits); RFC 9106 (Argon2); NIST SP 800-107 (HMAC tag lengths)', url: 'https://www.rfc-editor.org/rfc/rfc9106' },

  init: function (api) {
    var st = api.stage({ ratio: 0.34 });
    // الأرقام كلها محسوبة هنا من المعاملات، مش مكتوبة
    var NONCE_BITS = 96, MSGS = Math.pow(2, 32);
    var gcmCollide = 1 - Math.exp(-(MSGS * MSGS) / (2 * Math.pow(2, NONCE_BITS)));
    var argonKiB = 19456, argonPasses = 2;
    var rsaBits = 3072;
    var rows = [
      {
        need: { ar: 'تشفير بيانات في السكون', en: 'encrypt data at rest' },
        wrong: { ar: 'AES-CBC بدون مصادقة', en: 'AES-CBC with no authentication' },
        right: { ar: 'AES-256-GCM', en: 'AES-256-GCM' },
        stat: function () {
          return api.t('احتمال تكرار nonce بعد 2³² رسالة: ', 'nonce collision chance after 2^32 messages: ') +
            gcmCollide.toExponential(2) + api.t(' (≈2⁻³³)', ' (about 2^-33)');
        },
        why: { ar: 'CBC بيخليك تعدّل البايتات من غير ما حد يعرف. GCM بيصادق وبيحدد حد للـnonce.', en: 'CBC lets bytes change unnoticed. GCM authenticates and has a hard nonce limit.' },
        ref: 84
      },
      {
        need: { ar: 'مصادقة كلمة مرور', en: 'authenticating a password' },
        wrong: { ar: 'SHA-256 مرة واحدة', en: 'a single SHA-256' },
        right: { ar: 'Argon2id', en: 'Argon2id' },
        stat: function () {
          return api.t('تكلفة التخزين: ', 'memory cost: ') + argonKiB + api.t(' KiB × ', ' KiB x ') + argonPasses +
            api.t(' تمريرة = ', ' passes = ') + (argonKiB * argonPasses / 1024).toFixed(1) + api.t(' ميجابايت-تمريرة', ' MiB-passes');
        },
        why: { ar: 'هاش واحد بيتحسب بمليارات في الثانية على كارت شاشة. Argon2id بيستهلك ذاكرة عشان يمنع التوازي.', en: 'One hash runs billions per second on a GPU. Argon2id spends memory to block parallelism.' },
        ref: 37
      },
      {
        need: { ar: 'توقيع على مستند', en: 'signing a document' },
        wrong: { ar: 'RSA خام بدون حشو', en: 'raw RSA with no padding' },
        right: { ar: 'RSA-3072 PKCS#1 v1.5 أو PSS', en: 'RSA-3072 PKCS#1 v1.5 or PSS' },
        stat: function () {
          return api.t('حجم التوقيع: ', 'signature size: ') + Math.ceil(rsaBits / 8) + api.t(' بايت (', ' bytes (') + rsaBits + api.t(' بت)', ' bits)');
        },
        why: { ar: 'التوقيع الخام قابل للتزوير بمضاعفة الرسالة. الحشو بيربط البنية بالرسالة.', en: 'Raw signatures are forgeable by multiplying messages. Padding binds structure to the message.' },
        ref: 33
      },
      {
        need: { ar: 'اتفاق على مفتاح', en: 'agreeing on a key' },
        wrong: { ar: 'RSA لتوزيع المفتاح', en: 'RSA key transport' },
        right: { ar: 'ECDH X25519', en: 'ECDH X25519' },
        stat: function () {
          return api.t('طول المفتاح المشترك: ', 'shared secret length: ') + 32 + api.t(' بايت = ', ' bytes = ') + (32 * 8) + api.t(' بت', ' bits');
        },
        why: { ar: 'RSA بيحمل المفتاح (ومحتاج مفتاح دايم). ECDH بيشتقه من الطرفين، وكل جلسة مفتاح جديد.', en: 'RSA carries a key (and needs a long-lived one). ECDH derives it on both sides, fresh per session.' },
        ref: 31
      },
      {
        need: { ar: 'سلامة رسالة', en: 'message integrity' },
        wrong: { ar: 'SHA-256 بدون مفتاح', en: 'unkeyed SHA-256' },
        right: { ar: 'HMAC-SHA-256', en: 'HMAC-SHA-256' },
        stat: function () {
          var tag = 16;
          return api.t('وسم مقتطع ', 'truncated tag ') + tag + api.t(' بايت ← تزوير 2⁻¹²⁸', ' bytes, forgery 2^-128');
        },
        why: { ar: 'هاش من غير مفتاح أي حد يقدر يحسبه. HMAC بيربط المفتاح بالرسالة.', en: 'An unkeyed hash can be recomputed by anyone. HMAC binds the key to the message.' },
        ref: 34
      },
      {
        need: { ar: 'تخزين كلمة مرور قديمة', en: 'storing a legacy password' },
        wrong: { ar: 'MD5 أو SHA-1', en: 'MD5 or SHA-1' },
        right: { ar: 'bcrypt cost 12', en: 'bcrypt cost 12' },
        stat: function () {
          return api.t('عدد التكرارات: 2¹² = ', 'iterations: 2^12 = ') + Math.pow(2, 12).toLocaleString('en-US');
        },
        why: { ar: 'MD5 بيتهشم على كروت الشاشة. bcrypt بيفرض وقت وشغل متسلسل.', en: 'MD5 shatters on GPUs. bcrypt forces time and sequential work.' },
        ref: 36
      }
    ];
    var sel = 0;
    api.ui.segmented(api.panel, {
      label: { ar: 'الحاجة', en: 'The need' }, value: '0',
      options: rows.map(function (r, i) { return { value: String(i), label: r.need }; }),
      onchange: function (v) { sel = parseInt(v, 10); draw(); }
    });
    var mR = api.metric({ label: { ar: 'الاختيار الصح', en: 'right pick' } });
    var mW = api.metric({ label: { ar: 'الشائع الغلط', en: 'popular wrong' } });
    var mS = api.metric({ label: { ar: 'الرقم الفاصل', en: 'the deciding number' } });

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h, i;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 30;
      CU.label(ctx, api.t('الست صفوف — والصف المختار بالتفصيل:', 'the six rows, with the selected one in full:'), x, y, '#93a6c0', { size: 10 });
      y += 20;
      for (i = 0; i < rows.length; i++) {
        var r = rows[i], on = i === sel, yy = y + i * 22;
        CU.box(ctx, x, yy - 13, w - 2 * x, 19, on ? 'rgba(55,214,194,0.10)' : null, on ? 'rgba(55,214,194,0.45)' : 'rgba(120,140,170,0.18)', 5);
        CU.label(ctx, api.t(r.need.ar, r.need.en), x + 10, yy, on ? '#e7eefc' : '#8ea0bb', { size: 9.5 });
        CU.label(ctx, api.t(r.wrong.ar, r.wrong.en), x + 210, yy, '#e2564a', { size: 9 });
        CU.label(ctx, api.t(r.right.ar, r.right.en), x + 400, yy, '#37d6c2', { size: 9 });
      }
      y += rows.length * 22 + 14;
      var r0 = rows[sel];
      CU.label(ctx, api.t('الاختيار الصح: ', 'right pick: ') + api.t(r0.right.ar, r0.right.en), x, y, '#37d6c2', { size: 10.5 }); y += 18;
      CU.label(ctx, api.t('ليه: ', 'why: ') + api.t(r0.why.ar, r0.why.en), x, y, '#cfd9ea', { size: 9.5 }); y += 18;
      CU.label(ctx, api.t('الرقم: ', 'the number: ') + r0.stat(), x, y, '#f7b23f', { size: 10 }); y += 18;
      CU.label(ctx, api.t('التفصيل في المحطة ', 'detail in station ') + r0.ref, x, y, '#7f92ae', { size: 9 });
      mR.set(api.t(r0.right.ar, r0.right.en));
      mW.set(api.t(r0.wrong.ar, r0.wrong.en));
      mS.set(r0.stat());
    }

    api.setTakeaway(api.t(
      'لو نسيت كل حاجة، افتكر الأربعة: صادق قبل ما تشفّر، مفتاح واحد لكل غرض، الكلمة السرية بتتخزن بكلفة مش بهاش، والتوقيع لازم يربط الرسالة نفسها.',
      'If you forget everything else, keep four: authenticate before you encrypt, one key per purpose, passwords are stored with cost not with a hash, and a signature must bind the message itself.'));
    draw();
    api.anim(function () { draw(); });
  }
});
