LAB.define({
  id: 'tls13', num: 49, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h10"/><circle cx="18" cy="17" r="2"/></svg>',
  title: { ar: 'مصافحة TLS 1.3: رسالتان ومفاتيح جاهزة', en: 'The TLS 1.3 handshake: two messages, keys ready' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'العميل بيبعت مفتاحه في أول رسالة، والسيرفر بيرد بمفتاحه — وبعدها كل حاجة مشفّرة بمفاتيح مشتقة بـHKDF.', en: 'The client sends its key share in the first message, the server answers with its own, and everything after runs under keys derived with HKDF.' },
  fact: {
    ar: 'TLS 1.3 شال كل الخطوات الزيادة: العميل بيبعت ClientHello وفيه مفتاحه المؤقت (key_share). السيرفر بيرد بـServerHello وفيه مفتاحه المؤقت، فيحصل الطرفان على سرّ مشترك من تبادل على منحنى. بعد كده كل حاجة بتتشتق منه بـHKDF: سرّ المصافحة، ثم مفاتيح حركة كل اتجاه، ثم سرّ رئيسي، ثم مفاتيح التطبيق. شهادة السيرفر بتوصل مشفّرة أصلًا، والسيرفر بيوقّع على الـtranscript كله — فأي تعديل في أي رسالة بيكسر التوقيع. النتيجة: مصافحة أسرع، وكل الاتصالات السابقة محمية حتى لو المفتاح طويل المدى اتكشف.',
    en: 'TLS 1.3 dropped the extra round trips: the client sends ClientHello carrying its ephemeral key share, the server answers with ServerHello carrying its own, and both sides now hold a shared secret from a curve exchange. Everything after is derived from it with HKDF: the handshake secret, then traffic keys per direction, then a master secret, then application keys. The server certificate already arrives encrypted, and the server signs the whole transcript, so changing any message breaks the signature. The result is a faster handshake, and every earlier connection stays protected even if the long-term key leaks later.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «الخطوة» من 1 لـ6 وشوف الرسائل بتتبعت والمفاتيح بتتشتق في نفس اللحظة. لاحظ إن الشهادة نفسها بتوصل بعد ما التشفير يبدأ.',
    en: '<b>Try this:</b> move the step from 1 to 6 and watch messages go out while keys are derived at the same moment. Notice the certificate itself arrives only after encryption has begun.'
  },
  schematic: false,
  source: { label: 'RFC 8446 §4.4 (handshake), §7.1 (key schedule)', url: 'https://www.rfc-editor.org/rfc/rfc8446' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var step = 1;
    var client = CR.ecKeypair(), server = CR.ecKeypair();
    var shared = CR.ecdh(client.d, server.Q);

    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mKeys = api.metric({ label: { ar: 'مفاتيح جاهزة', en: 'Keys ready' } });
    var mSecret = api.metric({ label: { ar: 'السرّ المشترك', en: 'Shared secret' } });

    // HKDF-Expand-Label من RFC 8446 §7.1
    function expandLabel(secret, label, context, len) {
      var full = 'tls13 ' + label;
      var info = [len >> 8, len & 255, full.length].concat(CR.utf8(full), [context.length]).concat(context);
      return CR.hkdfExpand(secret, info, len);
    }
    function bigBytes(n, len) { return CR.bigToBytes(n, len); }
    var sharedBytes = bigBytes(shared, 32);
    var early = CR.hkdfExtract(CR.zeros(32), [0]);
    var derived = expandLabel(early, 'derived', CR.sha256([]), 32);
    var hsSecret = CR.hkdfExtract(derived, sharedBytes);
    var helloC = CR.utf8('ClientHello|key_share|' + client.Q.x.toString(16));
    var helloS = CR.utf8('ServerHello|key_share|' + server.Q.x.toString(16));
    var th = CR.sha256(helloC.concat(helloS));
    var cHs = expandLabel(hsSecret, 'c hs traffic', th, 32);
    var sHs = expandLabel(hsSecret, 's hs traffic', th, 32);
    var master = CR.hkdfExtract(expandLabel(hsSecret, 'derived', CR.sha256([]), 32), CR.zeros(32));
    var cAp = expandLabel(master, 'c ap traffic', th, 32);
    var sAp = expandLabel(master, 's ap traffic', th, 32);
    var finKey = expandLabel(cHs, 'finished', CR.sha256([]), 32);

    api.ui.slider(api.panel, {
      label: { ar: 'الخطوة', en: 'Step' }, min: 1, max: 6, step: 1, value: 1,
      oninput: function (v) { step = v; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>الأرقام حقيقية:</b> تبادل P-256 فعلي، وHKDF-SHA256 بالصيغة القياسية (tls13 + اسم المفتاح + الهاش). مخرجات المفاتيح هنا هي نفسها اللي بتحصل في الاتصال الحقيقي، بس بمفاتيح مؤقتة مولّدة الآن.',
      '<b>Real numbers:</b> an actual P-256 exchange and HKDF-SHA256 with the standard label format (tls13 plus the key name plus the transcript hash). The key material here is what a real connection derives, using ephemeral keys generated right now.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var lx = 40, rx = w - 40, top = 40;
      CU.label(ctx, api.t('العميل', 'Client'), lx, top - 14, '#37d6c2', { size: 11, weight: '700' });
      CU.label(ctx, api.t('السيرفر', 'Server'), rx, top - 14, '#4aa8e0', { size: 11, weight: '700', align: 'right' });
      ctx.strokeStyle = 'rgba(120,150,190,0.25)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(lx, top); ctx.lineTo(lx, h - 20); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(rx, top); ctx.lineTo(rx, h - 20); ctx.stroke();

      var msgs = [
        { n: 1, t: api.t('ClientHello + key_share', 'ClientHello + key_share'), dir: 1, color: '#37d6c2' },
        { n: 2, t: api.t('ServerHello + key_share', 'ServerHello + key_share'), dir: -1, color: '#4aa8e0' },
        { n: 3, t: api.t('شهادة + توقيع على الـtranscript (مشفّرة)', 'certificate + transcript signature (encrypted)'), dir: -1, color: '#4aa8e0' },
        { n: 4, t: api.t('Finished (HMAC على الـtranscript)', 'Finished (HMAC over the transcript)'), dir: -1, color: '#9a8cf8' },
        { n: 5, t: api.t('Finished من العميل', 'client Finished'), dir: 1, color: '#37d6c2' },
        { n: 6, t: api.t('بيانات التطبيق بمفاتيح جديدة', 'application data under new keys'), dir: 1, color: '#5bd97a' }
      ];
      var y = top + 26;
      msgs.forEach(function (m) {
        var active = step >= m.n;
        var col = active ? m.color : '#2a3a52';
        var x1 = m.dir === 1 ? lx : rx, x2 = m.dir === 1 ? rx : lx;
        if (active) CU.arrow(ctx, x1, y, x2, y, col, step === m.n ? false : true);
        CU.label(ctx, m.t, w / 2, y - 7, active ? col : '#3d4d66', { size: 10, align: 'center' });
        y += 30;
      });

      // لوحة المفاتيح
      var ky = top + 26 + msgs.length * 30 + 10;
      CU.label(ctx, api.t('المفاتيح المشتقة (HKDF-SHA256)', 'derived keys (HKDF-SHA256)'), 40, ky, '#93a6c0', { size: 10 });
      var rows = [
        [api.t('سرّ المصافحة', 'handshake secret'), hsSecret, step >= 2],
        [api.t('مفاتيح حركة المصافحة', 'handshake traffic keys'), cHs, step >= 3],
        [api.t('مفتاح Finished', 'finished key'), finKey, step >= 4],
        [api.t('سرّ رئيسي', 'master secret'), master, step >= 5],
        [api.t('مفاتيح التطبيق', 'application keys'), cAp, step >= 6]
      ];
      rows.forEach(function (r, i) {
        var yy = ky + 20 + i * 18;
        CU.label(ctx, r[0], 40, yy, r[2] ? '#93a6c0' : '#3d4d66', { size: 9.5 });
        CU.label(ctx, '\u202A' + (r[2] ? CR.hex(r[1]).slice(0, 32) : '—') + '\u202C', 190, yy, r[2] ? '#5bd97a' : '#3d4d66', { size: 9.5, mono: true });
      });

      mStep.set(step + '/6');
      mKeys.set(String(rows.filter(function (r) { return r[2]; }).length) + '/5');
      mSecret.set('\u202A' + CR.hex(sharedBytes).slice(0, 12) + '…\u202C');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TLS 1.3 بيبني كل مفاتيحه من سرّ واحد مؤقت، وبيوقّع على المحادثة كلها. رسالتان بس، وكل حاجة بعدهم مشفّرة ومربوطة.',
      '<b>Takeaway:</b> TLS 1.3 builds every key from one ephemeral secret and signs the whole conversation. Two messages, and everything after them is encrypted and bound together.'));
    api.anim(function () { draw(); });
    draw();
  }
});
