LAB.define({
  id: 'railfence', num: 7, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7l4.5 5L3 17M9 7l4.5 5L9 17M15 7l4.5 5L15 17"/></svg>',
  title: { ar: 'سياج السكة: إعادة ترتيب مش استبدال', en: 'Rail fence: reordering, not substituting' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'الحروف نفسها بتفضل زي ما هي، بس بتتكتب على خط متعرج وتُقرأ سطرًا سطرًا. صفر تغيير في الحروف.', en: 'The letters never change; they are written on a zigzag and read row by row. Zero substitution.' },
  fact: {
    ar: 'سياج السكة تشفير تبديل (transposition): بتكتب النص على عدد من السطور بشكل متعرج، وتقرأه سطرًا سطرًا. الحروف كلها موجودة بنفس التكرار — عشان كده تحليل التكرار لوحده مش بيكفيه؛ اللي بيكسره هو تجربة كل الأطوال (من 2 لـ n−1) وقياس «شبه النص بالإنجليزي» عن طريق ارتباط الحروف المتجاورة (bigrams). المساحة صغيرة: عدد السطور × طريقة القراءة.',
    en: 'Rail fence is a transposition cipher: write the text down a zigzag over several rails, then read the rails in order. Every letter survives with the same frequency, so frequency analysis alone fails; the break is trying every rail count and scoring the result by how English its adjacent letter pairs (bigrams) look. The keyspace is tiny: the number of rails times the reading order.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر عدد السطور من 2 لـ 7 وشوف الشكل المتعرج بيتغيّر. ثم اضغط «جرّب كل الأطوال» وشوف النص بيبان لوحده.',
    en: '<b>Try this:</b> move the rails from 2 to 7 and watch the zigzag change, then press “Try every rail count” and see the plaintext reappear.'
  },
  schematic: true,
  source: { label: 'Transposition cipher (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Transposition_cipher' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var rails = 3;
    var text = 'MEET ME AT THE OLD MILL AFTER SUNSET';
    var best = null;

    function pattern(n, r) {
      // نمط السطور لكل موضع: 0,1,2,1,0,1,2...
      var out = [], row = 0, dir = 1;
      for (var i = 0; i < n; i++) {
        out.push(row);
        if (r === 1) { row = 0; continue; }
        if (row === 0) dir = 1; else if (row === r - 1) dir = -1;
        row += dir;
      }
      return out;
    }
    function enc(s, r) {
      var t = s.toUpperCase().replace(/[^A-Z]/g, ''), p = pattern(t.length, r), rows = [];
      for (var i = 0; i < r; i++) rows.push('');
      for (i = 0; i < t.length; i++) rows[p[i]] += t[i];
      return rows.join('');
    }
    function dec(s, r) {
      var p = pattern(s.length, r), counts = [];
      for (var i = 0; i < r; i++) counts.push(0);
      for (i = 0; i < p.length; i++) counts[p[i]]++;
      var rows = [], k = 0;
      for (i = 0; i < r; i++) { rows.push(s.substr(k, counts[i])); k += counts[i]; }
      var idx = [], out = '';
      for (i = 0; i < r; i++) idx.push(0);
      for (i = 0; i < p.length; i++) out += rows[p[i]][idx[p[i]]++];
      return out;
    }
    var BIGRAMS = ['TH', 'HE', 'IN', 'ER', 'AN', 'RE', 'ON', 'AT', 'EN', 'ND', 'TI', 'ES', 'OR', 'TE', 'OF', 'ED', 'IS', 'IT', 'AL', 'AR'];
    function score(s) {
      var n = 0;
      for (var i = 0; i < s.length - 1; i++) if (BIGRAMS.indexOf(s.substr(i, 2)) >= 0) n++;
      return n / Math.max(1, s.length - 1);
    }

    var mRails = api.metric({ label: { ar: 'عدد السطور', en: 'Rails' } });
    var mScore = api.metric({ label: { ar: 'درجة الإنجليزية', en: 'English score' } });
    var mBest = api.metric({ label: { ar: 'أفضل طول', en: 'Best rails' } });

    api.ui.slider(api.panel, {
      label: { ar: 'عدد السطور', en: 'Rails' }, min: 2, max: 7, step: 1, value: rails,
      format: function (v) { return String(v); }, oninput: function (v) { rails = v; best = null; draw(); }
    });
    api.ui.text(api.panel, { label: { ar: 'النص', en: 'Message' }, value: text, maxLength: 40, oninput: function (v) { text = v || 'A'; best = null; draw(); } });
    CU.action(api.panel, api.t('جرّب كل الأطوال', 'Try every rail count'), function () {
      var ct = enc(text, rails), list = [];
      for (var r = 2; r <= 7; r++) list.push({ r: r, s: dec(ct, r), sc: score(dec(ct, r)) });
      list.sort(function (a, b) { return b.sc - a.sc; });
      best = { top: list[0], all: list };
      draw();
    }, 'danger');

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var t = text.toUpperCase().replace(/[^A-Z]/g, '');
      var p = pattern(t.length, rails);
      var x0 = 24, y0 = 56, cw = Math.min(16, (w - 60) / Math.max(1, t.length)), rh = Math.min(24, (h * 0.4) / rails);
      // رسم المسار المتعرج
      ctx.save();
      ctx.strokeStyle = 'rgba(247,178,63,0.35)'; ctx.lineWidth = 1.2;
      ctx.beginPath();
      for (var i = 0; i < t.length; i++) {
        var x = x0 + i * cw, y = y0 + p[i] * rh + rh / 2;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke();
      ctx.restore();
      for (i = 0; i < t.length; i++) {
        var x2 = x0 + i * cw, y2 = y0 + p[i] * rh;
        CU.label(ctx, t[i], x2, y2 + rh / 2 + 3, p[i] === 0 ? '#37d6c2' : '#93a6c0', { size: 10, mono: true });
      }
      // الشفرة: قراءة سطرًا سطرًا
      var ct = enc(text, rails);
      CU.label(ctx, api.t('المشفّر (سطرًا سطرًا): ', 'Cipher (rail by rail): ') + ct, x0, y0 + rails * rh + 22, '#37d6c2', { size: 11, mono: true });

      if (best) {
        var by = y0 + rails * rh + 52;
        CU.label(ctx, api.t('كل الأطوال المحتملة مرتبة بدرجة الإنجليزية:', 'Every rail count, ranked by English score:'), x0, by, '#93a6c0', { size: 10.5 });
        best.all.forEach(function (o, k) {
          var col = k === 0 ? '#5bd97a' : 'rgba(160,185,215,0.75)';
          CU.label(ctx, 'r=' + o.r + '  ' + Math.round(o.sc * 100) + '%  ' + o.s.slice(0, 34), x0, by + 18 + k * 15, col, { size: 10, mono: true });
        });
      }
      mRails.set(String(rails));
      mScore.set(best ? Math.round(best.top.sc * 100) + '%' : Math.round(score(dec(ct, rails)) * 100) + '%');
      mBest.set(best ? String(best.top.r) : '—');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> إعادة الترتيب بتخفي المعنى من غير ما تغيّر الحروف. الكسر بسيط لأن مساحة المفاتيح صغيرة والنتيجة سهلة التقييم — خاصيتان لازم أي تشفير حديث يقفلهم.',
      '<b>Takeaway:</b> Reordering hides meaning without changing a single letter. It falls because the keyspace is small and candidate results are easy to score, two properties any modern cipher must close.'));
    api.anim(function () { draw(); });
    draw();
  }
});
