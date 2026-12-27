LAB.define({
  id: 'ecdh', num: 41, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 16c4-10 14-10 18 0"/><circle cx="8" cy="11" r="1.6"/><circle cx="16" cy="11" r="1.6"/></svg>',
  title: { ar: 'المنحنيات الإهليلجية: نفس التبادل على منحنى', en: 'Elliptic curves: the same exchange on a curve' },
  subtitle: { ar: 'المفتاح العام', en: 'Public key' },
  card: { ar: 'نقطة على منحنى، وضرب متكرر. نفس فكرة DH بمفاتيح أقصر بكتير — 256 بت بتساوي تقريبًا 3072 بت في RSA.', en: 'A point on a curve, multiplied repeatedly. The same idea as DH with far shorter keys: 256 bits is roughly equal to 3072-bit RSA.' },
  fact: {
    ar: 'المنحنى الإهليلجي مجموعة نقاط تحقق y² = x³ + ax + b. عندنا عملية «جمع»: خط بيقطع المنحنى في نقطتين، والنقطة التالتة معكوسة هي الناتج. و«ضرب» نقطة في عدد = جمع متكرر. تبادل المفاتيح على P-256: أليس سرّها d_A ومفتاحها العام Q_A = d_A·G، وبوب Q_B = d_B·G. المشترك = d_A·Q_B = d_B·Q_A = (d_A·d_B)·G. اللي في النص عنده Q_A وQ_B بس، ولازم يحل لوغاريتم متقطّع على المنحنى — أصعب بكتير من المجموعة العادية بنفس الطول، عشان كده 256 بت كفاية.',
    en: 'An elliptic curve is a set of points satisfying y² = x³ + ax + b. There is an “addition”: a line cuts the curve at two points, and the reflected third point is the sum. Multiplying a point by a number is repeated addition. Key exchange on P-256: Alice’s secret is d_A and her public key is Q_A = d_A·G; Bob’s is Q_B = d_B·G. The shared point is d_A·Q_B = d_B·Q_A = (d_A·d_B)·G. Anyone in the middle holds only Q_A and Q_B and must solve a discrete logarithm on the curve, which is far harder than in a plain group of the same size, and that is why 256 bits is enough.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «خطوة الجمع» وشوف الخط بيقطع المنحنى في نقطتين والناتج انعكاس التالتة. بعدين شوف السرّ المشترك تحت: نفس القيمة من الطرفين.',
    en: '<b>Try this:</b> move the addition step and watch the line cut the curve at two points while the result is the reflection of the third. Then check the shared secret below: the same value from both ends.'
  },
  schematic: false,
  source: { label: 'SEC 2 v2 (P-256 parameters); NIST SP 800-56A Rev.3 §5.7.1.2', url: 'https://csrc.nist.gov/pubs/sp/800/56/a/r3/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.54 });
    var dA = 0n, dB = 0n, QA = null, QB = null, S1 = null, S2 = null;
    var xP = 0.4, xQ = 1.6;

    var mBits = api.metric({ label: { ar: 'طول المفتاح', en: 'Key size' } });
    var mSame = api.metric({ label: { ar: 'السرّ المشترك', en: 'Shared secret' } });
    var mCmp = api.metric({ label: { ar: 'مقارنة بـ RSA', en: 'RSA equivalent' } });

    function newKeys() {
      var kp = CR.ecKeypair(), kp2 = CR.ecKeypair();
      dA = kp.d; QA = kp.Q; dB = kp2.d; QB = kp2.Q;
      S1 = CR.ecdh(dA, QB); S2 = CR.ecdh(dB, QA);
      draw();
    }
    // منحنى حقيقي على الأعداد الحقيقية للرسم: y² = x³ − 3x + 5
    function curveY(x) { var v = x * x * x - 3 * x + 5; return v >= 0 ? Math.sqrt(v) : null; }
    function ptOn(x) { var y = curveY(x); return y == null ? null : { x: x, y: y }; }

    api.ui.button(api.panel, { label: { ar: 'مفاتيح جديدة', en: 'New keys' }, onclick: newKeys });
    api.ui.slider(api.panel, {
      label: { ar: 'خطوة الجمع (نقطة البداية)', en: 'Addition step (start point)' }, min: -15, max: 25, step: 1, value: 4,
      format: function (v) { return 'x = ' + (v / 10).toFixed(1); },
      oninput: function (v) { xP = v / 10; xQ = xP + 0.9; draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>فوق:</b> المنحنى على الأعداد الحقيقية للتوضيح الهندسي. <b>تحت:</b> الحساب الحقيقي على P-256 (حقل أولي 256 بت) — نفس القوانين، بس كل رقم modulo عدد أولي.',
      '<b>Above:</b> the curve over the reals, to show the geometry. <b>Below:</b> the real arithmetic on P-256, a 256-bit prime field. Same rules, with every number taken modulo a prime.'));

    function draw() {
      if (!QA) { var kp = CR.ecKeypair(), kp2 = CR.ecKeypair(); dA = kp.d; QA = kp.Q; dB = kp2.d; QB = kp2.Q; S1 = CR.ecdh(dA, QB); S2 = CR.ecdh(dB, QA); }
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      // ---------- الرسم الهندسي ----------
      var gw = w - 60, gh = Math.min(h * 0.52, 210), gx = 30, gy = 24;
      var xmin = -2.2, xmax = 3.4, ymax = 6;
      function sx(x) { return gx + ((x - xmin) / (xmax - xmin)) * gw; }
      function sy(y) { return gy + gh / 2 - (y / ymax) * (gh / 2); }

      ctx.strokeStyle = 'rgba(120,150,190,0.25)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(gx, sy(0)); ctx.lineTo(gx + gw, sy(0)); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(sx(0), gy); ctx.lineTo(sx(0), gy + gh); ctx.stroke();

      ctx.beginPath(); ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.6;
      var first = true;
      for (var px = xmin; px <= xmax; px += 0.01) {
        var y = curveY(px); if (y == null) continue;
        if (first) { ctx.moveTo(sx(px), sy(y)); first = false; } else ctx.lineTo(sx(px), sy(y));
      }
      ctx.stroke();
      ctx.beginPath(); first = true;
      for (var px2 = xmax; px2 >= xmin; px2 -= 0.01) {
        var y2 = curveY(px2); if (y2 == null) continue;
        if (first) { ctx.moveTo(sx(px2), sy(-y2)); first = false; } else ctx.lineTo(sx(px2), sy(-y2));
      }
      ctx.stroke();

      var P = ptOn(xP), Q = ptOn(xQ);
      if (P && Q && Math.abs(P.x - Q.x) > 0.01) {
        var slope = (Q.y - P.y) / (Q.x - P.x);
        var xr = slope * slope - P.x - Q.x;
        var yr = P.y + slope * (xr - P.x);
        ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 1.2; ctx.setLineDash([5, 4]);
        ctx.beginPath(); ctx.moveTo(sx(xmin), sy(P.y + slope * (xmin - P.x))); ctx.lineTo(sx(xmax), sy(P.y + slope * (xmax - P.x))); ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = '#f7b23f'; ctx.beginPath(); ctx.arc(sx(xr), sy(-yr), 4, 0, 7); ctx.fill();
        CU.label(ctx, api.t('P+Q', 'P+Q'), sx(xr) + 6, sy(-yr) + 4, '#f7b23f', { size: 10 });
        CU.label(ctx, api.t('النقطة التالتة (معكوسة)', 'third point (reflected)'), sx(xr) + 6, sy(yr) + 4, '#6b7f99', { size: 9 });
        ctx.fillStyle = 'rgba(247,178,63,0.5)'; ctx.beginPath(); ctx.arc(sx(xr), sy(yr), 3, 0, 7); ctx.fill();
      }
      if (P) { ctx.fillStyle = '#5bd97a'; ctx.beginPath(); ctx.arc(sx(P.x), sy(P.y), 4.5, 0, 7); ctx.fill(); CU.label(ctx, 'P', sx(P.x) + 6, sy(P.y) - 6, '#5bd97a', { size: 10 }); }
      if (Q) { ctx.fillStyle = '#4aa8e0'; ctx.beginPath(); ctx.arc(sx(Q.x), sy(Q.y), 4.5, 0, 7); ctx.fill(); CU.label(ctx, 'Q', sx(Q.x) + 6, sy(Q.y) - 6, '#4aa8e0', { size: 10 }); }

      // ---------- الحساب الحقيقي ----------
      var y0 = gy + gh + 34;
      function hex(n, len) { var s = n.toString(16); while (s.length < len) s = '0' + s; return s.slice(0, 18) + '…'; }
      CU.label(ctx, api.t('التبادل الحقيقي على P-256', 'the real exchange on P-256'), 30, y0 - 6, '#93a6c0', { size: 10.5 });
      CU.label(ctx, '\u202A' + 'Q_A = d_A·G  →  ' + hex(QA.x, 64) + '\u202C', 30, y0 + 14, '#37d6c2', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'Q_B = d_B·G  →  ' + hex(QB.x, 64) + '\u202C', 30, y0 + 34, '#4aa8e0', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'd_A·Q_B      →  ' + hex(S1, 64) + '\u202C', 30, y0 + 58, '#5bd97a', { size: 10.5, mono: true });
      CU.label(ctx, '\u202A' + 'd_B·Q_A      →  ' + hex(S2, 64) + '\u202C', 30, y0 + 78, '#5bd97a', { size: 10.5, mono: true });

      mBits.set('256 bit');
      mSame.set(S1 === S2 ? api.t('متطابق', 'matched') : api.t('مختلف', 'split'));
      mSame.tone(S1 === S2 ? '#5bd97a' : '#ef6472');
      mCmp.set(api.t('≈ 3072 بت', '≈ 3072 bit'));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> نفس تبادل DH بس على مجموعة نقاط. المفاتيح أقصر بكتير والأمان أعلى لكل بت، عشان كده TLS 1.3 وSignal والبيتكوين كلهم على منحنيات.',
      '<b>Takeaway:</b> the same DH exchange over a group of points. Keys are far shorter and each bit buys more security, which is why TLS 1.3, Signal and Bitcoin all run on curves.'));
    api.anim(function () { draw(); });
    newKeys();
  }
});
