LAB.define({
  id: 'length-extension', num: 32, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h8M13 12h8"/><circle cx="12" cy="12" r="2"/><path d="M17 8v8"/></svg>',
  title: { ar: 'تمديد الطول: MAC من H(سرّ ‖ رسالة)', en: 'Length extension: a MAC built as H(secret ‖ message)' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'لو بنيت MAC بـ H(سرّ ‖ رسالة)، تقدر تضيف بيانات جديدة لرسالة صحيحة وتطلع MAC سليم — بدون ما تعرف السرّ.', en: 'If you build a MAC as H(secret ‖ message), you can append data to a valid message and produce a valid MAC without knowing the secret.' },
  fact: {
    ar: 'هاشات Merkle–Damgård (SHA-256، SHA-1، MD5) بتشتغل ببلوكات: الحالة الداخلية بعد آخر بلوك هي الناتج نفسه. فلو عرفت H(سرّ ‖ m) وطول السرّ، تقدر تبدأ من الحالة دي وتكمل هاش على بيانات جديدة — كأنك عندك الآلة في نص الطريق. النتيجة: MAC سليم على سرّ ‖ m ‖ حشو ‖ بياناتك. الحشو نفسه (0x80 وأصفار والطول) بيبقى جزء من الرسالة، وأغلب السيرفرات بتتجاهله أو بتعتبره محارف غريبة. الحل: HMAC — لأنه بيعمل هاش مرتين وبيقفل الحالة الداخلية قبل ما تطلع بره.',
    en: 'Merkle–Damgård hashes (SHA-256, SHA-1, MD5) work block by block: the internal state after the last block is the output. So if you know H(secret ‖ m) and the secret length, you can start from that state and keep hashing new data, as if you held the machine mid-run. The result is a valid MAC over secret ‖ m ‖ padding ‖ your data. The padding (0x80, zeros, length) becomes part of the message, and most servers ignore it or treat it as junk characters. The fix is HMAC: it hashes twice and closes the inner state before anything leaves.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر البيانات المضافة وشوف السيرفر بيفضل يقبلها. حرّك «طول السرّ المفترض»: لما يطابق الطول الحقيقي، السيرفر بيقبل.',
    en: '<b>Try this:</b> change the appended data and watch the server keep accepting it. Move “assumed secret length”: when it matches the real length, the server accepts.'
  },
  schematic: false,
  source: { label: 'FIPS 180-4 §5.1.1 (padding); HMAC: RFC 2104', url: 'https://www.rfc-editor.org/rfc/rfc2104' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var secret = 's3cr3t-key';
    var msg = 'user=bob';
    var secretBytes = CR.utf8(secret);
    var msgBytes = CR.utf8(msg);
    var mac = CR.sha256(secretBytes.concat(msgBytes));
    var guessLen = secretBytes.length;
    var add = '&admin=1';

    var mAccept = api.metric({ label: { ar: 'السيرفر', en: 'Server' } });
    var mAdmin = api.metric({ label: { ar: 'admin', en: 'admin' } });
    var mLen = api.metric({ label: { ar: 'طول السرّ المفترض', en: 'Assumed secret length' } });

    // تحويل بايتات إلى كلمات 32 بت: الهاش بيتعامل مع الحالة كـ8 كلمات
    function wordsFromBytes(b) {
      var w = [];
      for (var i = 0; i < b.length; i += 4) w.push(((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0);
      return w;
    }
    api.ui.slider(api.panel, {
      label: { ar: 'طول السرّ المفترض (بايت)', en: 'Assumed secret length (bytes)' }, min: 0, max: 20, step: 1, value: guessLen,
      oninput: function (v) { guessLen = v; draw(); }
    });
    api.ui.text(api.panel, { label: { ar: 'بيانات يضيفها المهاجم', en: 'Data the attacker appends' }, value: add, maxLength: 24, oninput: function (v) { add = v; draw(); } });

    function compute() {
      var addBytes = CR.utf8(add);
      var glue = CR.sha256Glue(guessLen + msgBytes.length);      // الحشو كما يراه المهاجم
      // طول الرسالة اللي اتعملهاش هاش لحد دلوقتي = السرّ + الرسالة + الحشو
      var state = { h: wordsFromBytes(mac), len: guessLen + msgBytes.length + glue.length };
      var forgedMac = CR.sha256Continue(state, addBytes);         // MAC محسوب من نص الطريق
      var forgedMsg = msgBytes.concat(glue).concat(addBytes);
      var serverMac = CR.sha256(secretBytes.concat(forgedMsg));   // السيرفر بيحسب من الأول
      var accept = CR.hex(forgedMac) === CR.hex(serverMac);
      return { glue: glue, forgedMsg: forgedMsg, forgedMac: forgedMac, accept: accept, addBytes: addBytes };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var r = compute();
      var x0 = 26, cw = 15, ch = 17;
      CU.label(ctx, api.t('الرسالة الأصلية اللي شافها المهاجم', 'the original message the attacker saw'), x0, 28, '#93a6c0', { size: 10.5 });
      var orig = msgBytes;
      CU.hexGrid(ctx, x0, 36, orig, { cw: cw, ch: ch, cols: Math.min(40, orig.length), size: 9, color: '#6b7f99' });

      CU.label(ctx, api.t('الرسالة المزوّرة: الأصل + حشو + بياناتك', 'forged message: original + padding + your data'), x0, 72, '#93a6c0', { size: 10.5 });
      var fm = r.forgedMsg;
      var changed = [];
      for (var i = orig.length; i < fm.length; i++) changed.push(i);
      CU.hexGrid(ctx, x0, 80, fm, { cw: cw, ch: ch, cols: 40, size: 9, color: '#5bd97a', changed: changed, changeColor: '#f7b23f' });

      // سطر MAC: الأصلي والمزوّر
      var y = 80 + Math.ceil(fm.length / 40) * ch + 26;
      CU.label(ctx, api.t('MAC الأصلي', 'original MAC'), x0, y, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + CR.hex(mac).slice(0, 24) + '\u202C', x0 + 96, y, '#6b7f99', { size: 10.5, mono: true });
      CU.label(ctx, api.t('MAC المزوّر', 'forged MAC'), x0, y + 20, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + CR.hex(r.forgedMac).slice(0, 24) + '\u202C', x0 + 96, y + 20, r.accept ? '#5bd97a' : '#ef6472', { size: 10.5, mono: true });

      var col = r.accept ? '#5bd97a' : '#ef6472';
      CU.box(ctx, x0, y + 34, 190, 24, col + '22', col + '66', 6);
      CU.label(ctx, r.accept ? api.t('السيرفر: MAC صحيح ✓', 'server: MAC valid ✓') : api.t('السيرفر: MAC مرفوض', 'server: MAC rejected'), x0 + 95, y + 50, col, { size: 10.5, align: 'center' });

      mAccept.set(r.accept ? api.t('قبل', 'accepted') : api.t('رفض', 'rejected'));
      mAccept.tone(col);
      mAdmin.set(r.accept ? api.t('مفعّل', 'on') : api.t('مقفول', 'off'));
      mAdmin.tone(r.accept ? '#ef6472' : '#5bd97a');
      mLen.set(String(guessLen));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ما تبنيش MAC بـ H(سرّ ‖ رسالة). استخدم HMAC (أو AEAD زي GCM). نفس العيب في SHA-256 وSHA-1 وMD5 — التصميم واحد، والحل واحد.',
      '<b>Takeaway:</b> never build a MAC as H(secret ‖ message). Use HMAC, or an AEAD like GCM. The flaw is the same in SHA-256, SHA-1 and MD5: same design, same fix.'));
    api.anim(function () { draw(); });
    draw();
  }
});
