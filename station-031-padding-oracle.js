LAB.define({
  id: 'padding-oracle', num: 31, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="4" width="18" height="5" rx="1.2"/><rect x="3" y="15" width="18" height="5" rx="1.2"/><path d="M9 9v6"/><path d="M15 9v6"/></svg>',
  title: { ar: 'أوراكل الحشو: تفك الرسالة بايت بايت', en: 'Padding oracle: decrypt it byte by byte' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'سيرفر بيردّ «حشو غلط» بدل «فشل» — وبكده بيدّي المهاجم مفتاح يفك بيه الرسالة كلها.', en: 'A server that answers “bad padding” instead of a flat “failed” hands the attacker a key to the whole message.' },
  fact: {
    ar: 'في CBC، آخر بلوك بيتفك كده: P = D(C) ⊕ C_prev. لو المهاجم يقدر يغيّر C_prev ويسأل السيرفر «الحشو سليم؟» وياخد إجابة، يقدر يعرف D(C) بايت بايت بدون المفتاح: يظبط آخر بايتات C_prev بحيث تطلع حشو صالح لقيمة p، ويجرّب 256 تخمين على البايت اللي قبله لحد ما السيرفر يقول «سليم». لما يعرف D(C) كلها، P = D(C) ⊕ C_prev الأصلي — والرسالة اتفتحت. متوسط الاستدعاءات ≈ 128 لكل بايت (2,048 للبلوك)، وكلها طلبات عادية مش هجمات ظاهرة.',
    en: 'In CBC the last block decrypts as P = D(C) ⊕ C_prev. If an attacker can change C_prev, ask the server “is the padding valid?” and read the answer, they can learn D(C) byte by byte without the key: arrange the tail of C_prev so it yields valid padding for value p, then try 256 guesses on the byte before it until the server says “valid”. Once D(C) is known, P = D(C) ⊕ the original C_prev, and the message is open. That costs about 128 oracle calls per byte (2,048 per block), all ordinary requests that look like nothing.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «شغّل» وشوف البايتات بتتفتح من الآخر للأول. جرّب «خطوة واحدة» ببطء عشان تشوف كل تخمين. لاحظ إن الأوراكل بيقول كلمة واحدة بس: صالح أو لا.',
    en: '<b>Try this:</b> press “Run” and watch bytes open from the end backwards. Step slowly to see each guess, and notice the oracle only ever says one word: valid or not.'
  },
  schematic: false,
  source: { label: 'Vaudenay (2002) — CBC padding oracle; RFC 5652 §6.3', url: 'https://www.rfc-editor.org/rfc/rfc5652' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var key = CR.unhex('0f1571c947d9e8590cb7add6af7f6798');
    var iv = CR.unhex('000102030405060708090a0b0c0d0e0f');
    var secret = 'adm=0;user=alice;ok';
    var ct = CR.cbcEncrypt(key, iv, CR.utf8(secret));
    var C1 = ct.slice(0, 16), C2 = ct.slice(16, 32);
    var I = new Array(16), P = new Array(16);
    var pos = 15, pad = 1, guess = 0, calls = 0, done = false, timer = null, lastOk = null, cur = CR.zeros(16);

    var mCalls = api.metric({ label: { ar: 'استدعاءات الأوراكل', en: 'Oracle calls' } });
    var mBytes = api.metric({ label: { ar: 'بايتات مفتوحة', en: 'Bytes recovered' } });
    var mText = api.metric({ label: { ar: 'الرسالة المفتوحة', en: 'Recovered message' } });

    // الأوراكل: بترجّع true لو الحشو سليم. ده كل اللي المهاجم بيشوفه من السيرفر.
    function oracle(c1p) {
      var p = CR.cbcDecrypt(key, c1p, C2);
      return CR.unpad7(p).ok;
    }
    // بناء C_prev المزوّر: البايتات المعروفة بتتظبط عشان تطلع حشو قيمته pad،
    // والبايت الحالي بيتغيّر مع كل تخمين.
    function buildC1() {
      var c1 = CR.zeros(16);
      for (var j = pos + 1; j < 16; j++) c1[j] = I[j] ^ pad;
      c1[pos] = guess;
      return c1;
    }
    function step() {
      if (done) return;
      var c1 = buildC1();
      var ok = oracle(c1);
      calls++;
      // الحالة الحرجة: عند pad=1 التخمين ممكن ينجح بسبب حشو 0x02 0x02 طبيعي،
      // مش بسبب 0x01. الفحص القياسي: نغيّر البايت اللي قبله — الحشو الحقيقي
      // (بايت واحد) بيفضل سليم، والإيجابية الكاذبة بتتكسر.
      if (ok && pad === 1) {
        var test = c1.slice(); test[14] ^= 0xff;
        if (!oracle(test)) { ok = false; calls++; }
      }
      cur = c1; lastOk = ok;
      if (ok) {
        I[pos] = guess ^ pad;
        P[pos] = I[pos] ^ C1[pos];
        pos--; pad++; guess = 0;
        if (pos < 0) { done = true; stopRun(); }
      } else guess++;
      draw();
    }
    function reset() {
      stopRun(); I = new Array(16); P = new Array(16);
      pos = 15; pad = 1; guess = 0; calls = 0; done = false; lastOk = null; cur = CR.zeros(16);
      draw();
    }
    function stopRun() { if (timer) { clearInterval(timer); timer = null; } }
    api.onCleanup(stopRun);

    api.ui.button(api.panel, { label: { ar: 'خطوة واحدة (تخمين واحد)', en: 'One step (one guess)' }, onclick: function () { stopRun(); step(); } });
    api.ui.button(api.panel, { label: { ar: 'شغّل الهجوم', en: 'Run the attack' }, onclick: function () { if (timer) { stopRun(); return; } timer = setInterval(step, 12); } });
    api.ui.button(api.panel, { label: { ar: 'إعادة من الأول', en: 'Start over' }, onclick: reset });
    CU.note(api.panel, api.t(
      '<b>الإصلاح:</b> ردّ واحد ثابت لأي فشل، وتحقق من الوسم قبل الفك (GCM)، وما تفصلش بين «حشو غلط» و«بيانات غلط» في أي سجل أو وقت استجابة. الهجوم ده اشتغل فعليًا على TLS وASP.NET وTomcat.',
      '<b>The fix:</b> one flat failure for any error, verify a tag before decrypting (GCM), and never separate “bad padding” from “bad data” in a log or a timing difference. This attack worked in the field against TLS, ASP.NET and Tomcat.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var cw = Math.min(26, (w - 90) / 16), x0 = 30;
      var changed = [];
      for (var j = pos + 1; j < 16; j++) changed.push(j);
      if (pos >= 0) changed.push(pos);

      CU.label(ctx, api.t('البلوك المستهدف C2 (ثابت)', 'target block C2 (fixed)'), x0, 32, '#93a6c0', { size: 10.5 });
      CU.hexGrid(ctx, x0, 40, C2, { cw: cw, ch: 20, cols: 16, size: 9.5, color: '#37d6c2' });

      CU.label(ctx, api.t('البلوك السابق C1 (الأصلي)', 'previous block C1 (original)'), x0, 86, '#93a6c0', { size: 10.5 });
      CU.hexGrid(ctx, x0, 94, C1, { cw: cw, ch: 20, cols: 16, size: 9.5, color: '#6b7f99' });

      CU.label(ctx, api.t('C1′ المزوّر: حشو صالح؟', 'forged C1′: valid padding?'), x0, 140, '#93a6c0', { size: 10.5 });
      CU.hexGrid(ctx, x0, 148, cur, { cw: cw, ch: 20, cols: 16, size: 9.5, color: '#9a8cf8', changed: changed, changeColor: '#f7b23f' });

      var y = 200;
      if (lastOk !== null) {
        var col = lastOk ? '#5bd97a' : '#ef6472';
        CU.box(ctx, x0, y, 132, 26, col + '22', col + '66', 6);
        CU.label(ctx, lastOk ? api.t('السيرفر: حشو سليم', 'server: padding OK') : api.t('السيرفر: حشو غلط', 'server: bad padding'), x0 + 66, y + 17, col, { size: 10.5, align: 'center' });
        CU.label(ctx, done
          ? api.t('البلوك اتفتح بالكامل في ' + calls + ' استدعاء', 'the block opened in ' + calls + ' calls')
          : api.t('\u202A' + 'byte ' + pos + ' · padding = ' + pad + '\u202C', '\u202A' + 'byte ' + pos + ' · padding = ' + pad + '\u202C'),
          x0 + 150, y + 17, '#93a6c0', { size: 10.5 });
      }

      // النص المستعاد: البايتات المعروفة بلون، والمجهولة نقط
      CU.label(ctx, api.t('البلوك اللي فتحه المهاجم', 'the block the attacker opened'), x0, y + 56, '#93a6c0', { size: 10.5 });
      var shown = '';
      for (var i = 0; i < 16; i++) shown += (P[i] == null ? '·' : (P[i] >= 32 && P[i] < 127 ? String.fromCharCode(P[i]) : '·'));
      CU.label(ctx, shown, x0, y + 80, done ? '#5bd97a' : '#eaf1fa', { size: 15, mono: true });
      CU.label(ctx, api.t('الأصل: ' + secret, 'truth: ' + secret), x0, y + 106, '#6b7f99', { size: 10.5, mono: true });

      mCalls.set(String(calls));
      mBytes.set(String(16 - 1 - pos) + '/16');
      mText.set(done ? shown : shown.replace(/·+$/, '') + '…');
      mText.tone(done ? '#5bd97a' : '#eaf1fa');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> «خطأ في الحشو» جملة واحدة بتساوي تسريب الرسالة كلها. أي رسالة فشل مختلفة — حتى في التوقيت — بتتحوّل لمفتاح.',
      '<b>Takeaway:</b> one sentence of “padding error” equals leaking the whole message. Any distinguishable failure, timing included, becomes a key.'));
    api.anim(function () { draw(); });
    draw();
  }
});
