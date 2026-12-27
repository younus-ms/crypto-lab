LAB.define({
  id: 'columnar', num: 8, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 5h5v14H4zM10 5h5v14h-5zM16 5h4v14h-4z"/></svg>',
  title: { ar: 'تبديل الأعمدة: ترتيب بالمفتاح', en: 'Columnar transposition: order by keyword' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'بتكتب النص في صفوف، وترتيب الأعمدة بيجي من ترتيب حروف المفتاح أبجديًا. الترتيب هو المفتاح.', en: 'Write the text in rows; the column order comes from sorting the keyword’s letters alphabetically. The order is the key.' },
  fact: {
    ar: 'في تبديل الأعمدة: تكتب النص في جدول بعرض = طول المفتاح، وتحتها تحط المفتاح. بعدين ترقّم أعمدة المفتاح حسب الترتيب الأبجدي (أصغر حرف = عمود 1)، وتقرأ الأعمدة بالترتيب الرقمي. الفك بيعيد بناء الجدول بنفس الترتيب. عدد الترتيبات = (طول المفتاح)!، وده بيبان كبير، لكن الحروف نفسها ما اتغيّرتش، فالكسر بيعتمد على تجربة أطوال المفاتيح وتقييم النتيجة — والجداول المتكررة بتفضح الطول.',
    en: 'In columnar transposition you write the text into a table as wide as the keyword and put the keyword underneath. Number the columns by alphabetical order of the keyword letters (smallest letter = column 1) and read the columns in that order. Decryption rebuilds the table the same way. The keyspace is (key length)!, which sounds large, but not one letter changes value, so the break is trying key lengths and scoring the result; repeated patterns also reveal the length.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر المفتاح وشوف أرقام الأعمدة بتتغيّر. بعدين شوف ترتيب القراءة على الجدول — الشفرة هي الأعمدة مقروءة بالأرقام.',
    en: '<b>Try this:</b> change the keyword and watch the column numbers move, then read the ciphertext off the grid in the numbered order.'
  },
  schematic: true,
  source: { label: 'Transposition cipher — columnar (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Transposition_cipher#Columnar_transposition' },

  init: function (api) {
    var st = api.stage({ ratio: 0.56 });
    var key = 'ZEBRAS';
    var text = 'WE ARE DISCOVERED FLEE AT ONCE';

    function order(k) {
      var letters = k.toUpperCase().replace(/[^A-Z]/g, '').split('');
      var idx = letters.map(function (c, i) { return { c: c, i: i }; });
      idx.sort(function (a, b) { return a.c < b.c ? -1 : a.c > b.c ? 1 : a.i - b.i; });
      var rank = [];
      idx.forEach(function (o, r) { rank[o.i] = r + 1; });
      return { letters: letters, rank: rank };
    }
    function enc(s, k) {
      var o = order(k), width = o.letters.length;
      var t = s.toUpperCase().replace(/[^A-Z]/g, '');
      var rows = Math.ceil(t.length / width), grid = [];
      for (var r = 0; r < rows; r++) grid.push([]);
      for (var i = 0; i < rows * width; i++) grid[Math.floor(i / width)].push(t[i] || '');
      var out = '';
      for (var rank = 1; rank <= width; rank++) {
        var col = o.rank.indexOf(rank);
        for (r = 0; r < rows; r++) out += grid[r][col] || '';
      }
      return { ct: out, grid: grid, o: o, width: width, rows: rows };
    }

    var mW = api.metric({ label: { ar: 'عرض الجدول', en: 'Width' } });
    var mKeys = api.metric({ label: { ar: 'ترتيبات ممكنة', en: 'Possible orders' } });
    var mExp = api.metric({ label: { ar: 'زيادة الطول', en: 'Length change' } });

    api.ui.text(api.panel, { label: { ar: 'المفتاح', en: 'Keyword' }, value: key, maxLength: 8, oninput: function (v) { key = v || 'A'; draw(); } });
    api.ui.text(api.panel, { label: { ar: 'النص', en: 'Message' }, value: text, maxLength: 32, oninput: function (v) { text = v || 'A'; draw(); } });

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var e = enc(text, key), cs = Math.min(38, (w - 80) / Math.max(1, e.width));
      var gx = 24, gy = 68;
      // صف المفتاح + الأرقام
      e.o.letters.forEach(function (c, i) {
        CU.box(ctx, gx + i * cs, gy - 52, cs - 4, 24, 'rgba(154,140,248,0.12)', 'rgba(154,140,248,0.45)', 6);
        CU.label(ctx, c, gx + i * cs + (cs - 4) / 2, gy - 35, '#9a8cf8', { align: 'center', size: 12, mono: true });
        CU.box(ctx, gx + i * cs, gy - 24, cs - 4, 20, 'rgba(247,178,63,0.10)', 'rgba(247,178,63,0.35)', 5);
        CU.label(ctx, String(e.o.rank[i]), gx + i * cs + (cs - 4) / 2, gy - 10, '#f7b23f', { align: 'center', size: 10, mono: true });
      });
      // الشبكة
      for (var r = 0; r < e.rows; r++) {
        for (var c = 0; c < e.width; c++) {
          var ch = e.grid[r][c] || '';
          CU.box(ctx, gx + c * cs, gy + r * cs, cs - 4, cs - 4, 'rgba(12,20,33,0.9)', '#1a2941', 5);
          CU.label(ctx, ch, gx + c * cs + (cs - 4) / 2, gy + r * cs + cs / 2 + 2, '#eaf1fa', { align: 'center', size: 11, mono: true });
        }
      }
      // القراءة بالترتيب
      var px = gx, py = gy + e.rows * cs + 26;
      CU.label(ctx, api.t('القراءة: أعمدة بالأرقام 1→' + e.width, 'Reading: columns by number 1→' + e.width), px, py, '#93a6c0', { size: 10.5 });
      var acc = '';
      for (var rank = 1; rank <= e.width; rank++) {
        var col = e.o.rank.indexOf(rank);
        var seg = '';
        for (r = 0; r < e.rows; r++) seg += e.grid[r][col] || '';
        CU.label(ctx, '[' + rank + '] ' + seg, px, py + 18 + (rank - 1) * 15, rank % 2 ? '#37d6c2' : '#5bd97a', { size: 10, mono: true });
        acc += seg;
      }
      CU.label(ctx, api.t('المشفّر: ', 'Cipher: ') + acc, px, h - 22, '#37d6c2', { size: 11.5, mono: true });

      mW.set(String(e.width));
      var perms = 1; for (var i = 2; i <= e.width; i++) perms *= i;
      mKeys.set(perms.toLocaleString('en-US'));
      mExp.set('0', api.t('حرف', 'chars'));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الترتيب الأبجدي للمفتاح هو كل الأمان هنا. نفس الحروف، نفس التكرار — ومساحة (طول المفتاح)! بتتكسر لأن النتيجة سهلة التقييم.',
      '<b>Takeaway:</b> The keyword’s alphabetical order is the entire secret. Same letters, same frequencies, and a (length)! keyspace that still falls because candidate outputs are easy to score.'));
    api.anim(function () { draw(); });
    draw();
  }
});
