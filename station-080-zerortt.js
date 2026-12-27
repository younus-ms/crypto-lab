LAB.define({
  id: 'zerortt', num: 80, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h10"/><path d="M10 8l4 4-4 4"/><path d="M17 6a8 8 0 010 12"/></svg>',
  title: { ar: '0-RTT: بيانات مبكرة بتتكرر', en: '0-RTT: early data can be replayed' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'البيانات المبكرة بتوصل قبل المصافحة الكاملة، فمفيش nonce متفق عليه. اللي بيسجّلها يقدر يبعتها تاني زي ما هي.', en: 'Early data arrives before the full handshake, so no fresh nonce is agreed. Whoever records it can send the exact bytes again.' },
  fact: {
    ar: 'في TLS 1.3 العميل بيقدر يبعت 0-RTT مع أول رسالة باستخدام مفتاح مشتق من تذكرة جلسة قديمة. المشكلة إن الرسالة دي مش مربوطة بمصافحة جديدة، فأي طرف في النص سجّلها يقدر يعيد إرسالها زي ما هي، والسيرفر مش عنده طريقة يفرّق بين الأصل وإعادة الإرسال إلا لو حافظ على كاش للتذاكر المستخدمة (anti-replay). ده بيحمي جزئيًا وبس: الكاش مش موزّع بين السيرفرات، وسهل إن المهاجم يبعت النسخة الأصلية قبل ما توصل. عشان كده البروتوكول بيقول: 0-RTT للطلبات الآمنة للتكرار (GET) بس، وممنوع لأي حاجة بتغيّر حالة زي الدفع. المحطة دي بتشتق مفتاح التذكرة بـHMAC حقيقي وتعيد إرسال نفس البايتات.',
    en: 'In TLS 1.3 a client can send 0-RTT data with its first flight using a key derived from an old session ticket. That message is not bound to a fresh handshake, so anyone on the path who recorded it can resend the exact bytes, and the server cannot tell the original from the replay unless it keeps a cache of used tickets (anti-replay). That helps only partly: the cache is not shared across servers, and an attacker can race the original. This is why the protocol allows 0-RTT only for idempotent requests (GET) and forbids anything that changes state, such as payments. This station derives the ticket key with real HMAC and replays the identical bytes.'
  },
  tryThis: { ar: '<b>جرّب:</b> ابعت طلب مبكر، بعدين شغّل المهاجم وهو بيعيد نفس البايتات. بعدين شغّل الحماية وشوف الإعادة بترفض. الحماية بتشتغل على السيرفر الواحد بس.', en: '<b>Try this:</b> send an early request, then let the attacker resend the identical bytes. Then switch anti-replay on and watch the replay get rejected. The protection only covers a single server.' },
  schematic: false,
  source: { label: 'RFC 8446 §8 (0-RTT and anti-replay)', url: 'https://www.rfc-editor.org/rfc/rfc8446#section-8' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var TICKET_KEY = CR.utf8('server-ticket-key-2026');
    var ticketId = CR.hex(CR.hmac(TICKET_KEY, CR.utf8('session-1'))).slice(0, 12);
    var earlyKey = CR.hmac(TICKET_KEY, CR.utf8('early|' + ticketId));
    var BODY = 'POST /pay 100';
    var ctr = 0, log = [], charged = 0, antiReplay = false, used = {};

    var mCharged = api.metric({ label: { ar: 'المبلغ اتخصم', en: 'Charged' } });
    var mAcc = api.metric({ label: { ar: 'طلبات مقبولة', en: 'Accepted' } });
    var mProt = api.metric({ label: { ar: 'حماية الإعادة', en: 'Anti-replay' } });

    function bytesToHex(b) { return CR.hex(b); }
    // الطلب المبكر: نفس المفتاح المشتق من التذكرة، ووسم HMAC على البايتات
    function makeRequest() {
      ctr++;
      var payload = BODY + ' #' + ctr;
      var tag = bytesToHex(CR.hmac(earlyKey, CR.utf8(payload))).slice(0, 16);
      return { payload: payload, tag: tag, id: ticketId + ':' + ctr, bytes: payload + '|' + tag };
    }
    function deliver(req, isReplay) {
      var okTag = bytesToHex(CR.hmac(earlyKey, CR.utf8(req.payload))).slice(0, 16) === req.tag;
      var replay = !!used[req.id];
      var accepted = okTag && !(antiReplay && replay);
      if (accepted) { charged += 100; used[req.id] = true; }
      log.push({ text: req.payload, replay: isReplay, accepted: accepted, why: !okTag ? 'bad-tag' : (replay && antiReplay ? 'replay' : 'ok') });
      if (log.length > 6) log.shift();
      draw();
    }

    var last = null;
    api.ui.button(api.panel, { label: { ar: 'ابعت طلب مبكر', en: 'Send early data' }, primary: true, onclick: function () { last = makeRequest(); deliver(last, false); } });
    api.ui.button(api.panel, { label: { ar: 'المهاجم يعيد الإرسال', en: 'Attacker replays' }, onclick: function () { if (last) deliver(last, true); } });
    api.ui.toggle(api.panel, { label: { ar: 'كاش منع الإعادة', en: 'Anti-replay cache' }, value: false, onLabel: { ar: 'شغّال', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' }, onchange: function (v) { antiReplay = v; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'جلسة جديدة', en: 'New session' }, onclick: function () { log = []; charged = 0; used = {}; last = null; draw(); } });
    CU.note(api.panel, api.t(
      '<b>القاعدة:</b> 0-RTT للطلبات اللي تتكرر بأمان بس. أي طلب بيغيّر حالة لازم يستنى المصافحة الكاملة.',
      '<b>The rule:</b> 0-RTT only for requests that are safe to repeat. Anything that changes state must wait for the full handshake.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, 'ticket ' + ticketId + '  ·  early key = HMAC(ticket-key, "early|' + ticketId + '")', x, y, '#93a6c0', { size: 10 });
      y += 22;
      CU.label(ctx, api.t('سجل السيرفر:', 'server log:'), x, y, '#e7eefc', { size: 11 });
      y += 18;
      for (i = 0; i < log.length; i++) {
        var e = log[i];
        var label = (e.accepted ? '✓ ' : '✗ ') + e.text + (e.replay ? api.t('  (إعادة إرسال)', '  (replay)') : '');
        CU.label(ctx, label, x + 12, y, e.accepted ? '#5bd97a' : '#ef6472', { size: 10 });
        y += 17;
      }
      if (!log.length) { CU.label(ctx, api.t('مفيش طلبات لسه', 'no requests yet'), x + 12, y, '#5d708c', { size: 10 }); y += 17; }
      y += 12;
      var verdict = charged > 100;
      CU.label(ctx, api.t('الإجمالي المخصوم: ', 'total charged: ') + charged + (verdict ? api.t('  ✗ خصم مكرر', '  ✗ double charge') : ''), x, y, verdict ? '#ef6472' : '#5bd97a', { size: 12 });
      y += 22;
      CU.label(ctx, antiReplay
        ? api.t('كاش منع الإعادة شغّال: نفس التذكرة والعدّاد مرفوضة تاني.', 'anti-replay cache on: the same ticket and counter is refused the second time.')
        : api.t('مفيش كاش: نفس البايتات بتتقبل تاني وبتتخصم تاني.', 'no cache: the same bytes are accepted again and charged again.'), x, y, antiReplay ? '#5bd97a' : '#f7b23f', { size: 10 });
      mCharged.set(String(charged));
      mAcc.set(String(log.filter(function (e) { return e.accepted; }).length));
      mProt.set(antiReplay ? api.t('شغّال', 'on') : api.t('مقفول', 'off'));
    }

    api.setTakeaway(api.t(
      'البيانات المبكرة مقايضة: زمن أقل مقابل قابلية إعادة الإرسال. البروتوكول بيحددها للطلبات الآمنة، والسيرفر بيحمي نفسه بكاش — والكاش مش ضمانة كاملة.',
      'Early data is a trade: less latency for replayability. The protocol limits it to safe requests and the server defends itself with a cache — and the cache is not a full guarantee.'));
    draw();
    api.anim(function () { draw(); });
  }
});
