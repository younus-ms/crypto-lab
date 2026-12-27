LAB.define({
  id: 'ratchet', num: 93, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 4v4M12 16v4M4 12h4M16 12h4"/></svg>',
  title: { ar: 'السقّاطة المزدوجة: مفتاح بيتغيّر كل رسالة', en: 'The double ratchet: a key that changes every message' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'سلسلة مفاتيح لكل رسالة (سرّية أمامية)، وخطوة DH جديدة كل فترة (تعافي بعد اختراق). ده اللي بيعمله Signal.', en: 'A key chain per message (forward secrecy) plus a fresh DH step now and then (recovery after compromise). This is what Signal does.' },
  fact: {
    ar: 'السقّاطة المزدوجة (Signal، 2016) بتجمع حاجتين: سلسلة مفاتيح أحادية الاتجاه، وتبادل DH متجدد. سلسلة: CK′ = HMAC(CK, "chain") وmk = HMAC(CK, "message") — أي مفتاح رسالة بيتحسب من حالة السلسلة، والحالة الجديدة مش بترجع للقديمة، فكشف الجهاز النهارده ما بيفكش رسايل امبارح (سرّية أمامية). وخطوة DH: لما يوصل مفتاح عام جديد، الطرفان بيحسبوا سرّ DH جديد ويخلطوه مع المفتاح الجذري بـHKDF، فالمفتاح الجذري بيتغيّر ومهاجم كان شايف الحالة القديمة بيخسر القدرة على متابعة الرسايل الجديدة (تعافي بعد الاختراق). المحطة دي بتنفّذ السلسلتين وDH حقيقي في زمرة p=2q+1، وتوريك اللي بيحصل للحالة لو حد أخدها.',
    en: 'The double ratchet (Signal, 2016) combines two things: a one-way key chain and a renewing DH exchange. Chain: CK′ = HMAC(CK, "chain") and mk = HMAC(CK, "message") — each message key comes from the chain state, and the new state never recovers the old one, so seizing a device today does not open yesterday\'s messages (forward secrecy). DH step: when a new public key arrives, both sides compute a fresh DH secret and mix it into the root key with HKDF, so the root key changes and an attacker holding the old state loses the ability to follow new messages (post-compromise recovery). This station runs both chains and a real DH in the p=2q+1 group, and shows what happens to the state if someone takes it.'
  },
  tryThis: { ar: '<b>جرّب:</b> ابعت رسايل وشوف السلسلة بتتقدم. بعدين «اسرق الحالة»: مش هتقدر تفك الرسايل القديمة. بعدين اعمل خطوة DH: الحالة المسروقة بقت عديمة الفايدة.', en: '<b>Try this:</b> send messages and watch the chain advance. Then "steal the state": it cannot open earlier messages. Then take a DH step: the stolen state goes useless.' },
  schematic: false,
  source: { label: 'Signal Double Ratchet spec (2016); Perrin–Marlinspike', url: 'https://signal.org/docs/specifications/doubleratchet/' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var P = 2147483579n, Q = 1073741789n, G = 4n;
    var RK, CKs, sent = [], stolen = null, dhStep = 0;

    var mMsgs = api.metric({ label: { ar: 'رسايل', en: 'Messages' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    function powm(b, e, m) { var r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
    function modq(x) { return ((x % Q) + Q) % Q; }
    function hmacB(keyBytes, label) { return CR.hmac(keyBytes, CR.utf8(label)); }
    function hex(b) { return CR.hex(b).slice(0, 20); }
    function init() {
      RK = CR.sha256(CR.utf8('root-' + Date.now() + Math.random()));
      CKs = CR.sha256(CR.utf8('chain-' + Math.random()));
      sent = []; stolen = null; dhStep = 0;
      draw();
    }
    // رسالة: مفتاح الرسالة من السلسلة، وبعدها السلسلة بتتقدم
    function send() {
      var mk = hmacB(CKs, 'message');
      sent.push({ mk: mk, chainBefore: CKs, n: sent.length + 1 });
      CKs = hmacB(CKs, 'chain');
      draw();
    }
    function steal() { stolen = { RK: RK, CKs: CKs }; draw(); }
    // خطوة DH: سرّ جديد + HKDF مع المفتاح الجذري
    function dh() {
      var a = modq(CR.bytesToBig(CR.sha256(CR.utf8('a' + Math.random()))));
      var b = modq(CR.bytesToBig(CR.sha256(CR.utf8('b' + Math.random()))));
      var shared = powm(powm(G, b, P), a, P);
      var ikm = CR.utf8(shared.toString(16));
      var prk = CR.hkdfExtract(RK, ikm);
      RK = CR.hkdfExpand(prk, CR.utf8('ratchet'), 32);
      CKs = CR.sha256(RK.concat(CR.utf8('chain')));
      dhStep++;
      draw();
    }

    api.ui.button(api.panel, { label: { ar: 'ابعت رسالة', en: 'Send a message' }, primary: true, onclick: send });
    api.ui.button(api.panel, { label: { ar: 'اسرق حالة الجهاز', en: 'Steal the device state' }, onclick: steal });
    api.ui.button(api.panel, { label: { ar: 'خطوة DH جديدة', en: 'New DH step' }, onclick: dh });
    api.ui.button(api.panel, { label: { ar: 'جلسة جديدة', en: 'New session' }, onclick: init });
    CU.note(api.panel, api.t(
      '<b>اللي بيحميه كل جزء:</b> السلسلة بتحمي الماضي، وDH بيحمي المستقبل بعد الاختراق. من غير الاتنين مع بعض، الحماية ناقصة.',
      '<b>What each part buys:</b> the chain protects the past, and DH protects the future after a compromise. Without both, the protection has a hole.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, api.t('مفتاح جذري: ', 'root key: ') + hex(RK) + '…   ' + api.t('خطوات DH: ', 'DH steps: ') + dhStep, x, y, '#9a8cf8', { size: 10 }); y += 20;
      CU.label(ctx, api.t('سلسلة الإرسال: ', 'send chain: ') + hex(CKs) + '…', x, y, '#37d6c2', { size: 10 }); y += 22;
      for (i = 0; i < sent.length; i++) {
        CU.label(ctx, api.t('رسالة ', 'message ') + sent[i].n + '   mk = ' + hex(sent[i].mk) + '…', x + 10, y, '#cfd9ea', { size: 9 });
        y += 16;
        if (y > 32 + 20 + 22 + 6 * 16) { CU.label(ctx, api.t('…', '…'), x + 10, y, '#5d708c', { size: 9 }); break; }
      }
      y += 8;
      if (stolen) {
        // الحالة المسروقة: بتفتح الرسايل اللي بعدها بس لو مفيش DH جديد
        var canOpen = 0;
        for (i = 0; i < sent.length; i++) if (hex(sent[i].chainBefore) === hex(stolen.CKs)) canOpen++;
        CU.label(ctx, dhStep === 0
          ? api.t('الحالة المسروقة: بتشوف السلسلة الحالية، فالرسايل الجاية مكشوفة — لحد خطوة DH.', 'stolen state: it holds the current chain, so future messages are exposed — until a DH step.')
          : api.t('الحالة المسروقة قديمة: خطوة DH غيّرت الجذر والسلسلة، فمفيش رسالة جديدة مكشوفة.', 'stolen state is stale: a DH step changed the root and the chain, so no new message is exposed.'),
          x, y, dhStep === 0 ? '#ef6472' : '#5bd97a', { size: 10 });
        y += 18;
      }
      CU.label(ctx, api.t('الرسايل القديمة: مفاتيحها اتشالت من الحالة — مش قابلة للاسترجاع.', 'earlier messages: their keys left the state — they cannot be recovered.'), x, y, '#8ea0bb', { size: 9 });
      mMsgs.set(String(sent.length));
      mState.set(dhStep ? api.t('بعد DH', 'after DH') : api.t('سلسلة فقط', 'chain only'));
    }

    api.setTakeaway(api.t(
      'كل رسالة بمفتاح، وكل فترة بمفتاح جذري جديد. ده اللي بيخلي «سجّل النهارده وفكّ بكرة» خسارة: المفتاح اللي بيسجّله مش هيفتح اللي بعده.',
      'A key per message and a new root key now and then. That is what makes "record today, decrypt tomorrow" a loss: the key you capture will not open what comes next.'));
    init();
    api.anim(function () { draw(); });
  }
});
