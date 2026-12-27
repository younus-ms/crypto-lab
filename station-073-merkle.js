LAB.define({
  id: 'merkle', num: 73, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 4v5M6 20v-4h12v4"/><path d="M12 9l-6 3M12 9l6 3"/></svg>',
  title: { ar: 'شجرة ميركل: إثبات سجل واحد بلا الباقي', en: 'Merkle tree: prove one record without the rest' },
  subtitle: { ar: 'التجزئة', en: 'Hashing' },
  card: { ar: 'هاش لكل سجل، وهاش لكل زوج، لحد الجذر. عشان تثبت سجل، محتاج مسار واحد بس.', en: 'A hash per record, a hash per pair, up to the root. Proving one record needs one path only.' },
  fact: {
    ar: 'شجرة ميركل: الأوراق هاش لكل سجل، وكل عقدة فوق = H(يسار ‖ يمين)، والجذر بيلخّص الكل. إثبات إن سجل موجود = تعطي الأوراق الشقيقة على المسار للجذر (log₂ n هاش بس)، والمدقق يعيد الحساب ويقارن بالجذر. أي تغيير في أي سجل بيغيّر الجذر. التكلفة: إثبات سجل في شجرة مليون سجل = ٢٠ هاش. ده أساس شهادات الشفافية (Certificate Transparency) وgit وصور الحاويات.',
    en: 'A Merkle tree: leaves are a hash per record, every parent is H(left ‖ right), and the root summarises everything. Proving a record exists means handing over the sibling hashes on the path to the root (only log₂ n hashes); the verifier recomputes and compares to the root. Any change in any record changes the root. The cost: proving one record in a million-record tree takes 20 hashes. This is the basis of Certificate Transparency, git and container images.'
  },
  tryThis: { ar: '<b>جرّب:</b> اختر سجلًا وشوف مسار الإثبات (٤ هاشات لـ٨ سجلات). بعدين عدّل سجل وشوف الجذر بيتغيّر والإثبات بيفشل.', en: '<b>Try this:</b> pick a record and see its proof path (3 hashes for 8 records). Then edit a record: the root changes and the proof fails.' },
  schematic: false,
  source: { label: 'Merkle (1979); RFC 6962 (Certificate Transparency)', url: 'https://www.rfc-editor.org/rfc/rfc6962' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var base = ['tx1: alice->bob 10', 'tx2: bob->carol 3', 'tx3: carol->dan 7', 'tx4: dan->alice 1',
                'tx5: alice->erin 2', 'tx6: erin->bob 5', 'tx7: bob->dan 4', 'tx8: dan->carol 9'];
    var records = base.slice(), index = 3;
    var mRoot = api.metric({ label: { ar: 'الجذر', en: 'Root' } });
    var mProof = api.metric({ label: { ar: 'حجم الإثبات', en: 'Proof size' } });
    var mVerify = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });
    function leafOf(s) { return CR.sha256(CR.utf8(s)); }
    function nodeOf(a, b) { return CR.sha256(a.concat(b)); }
    function buildTree(recs) {
      var level = recs.map(leafOf), levels = [level];
      while (level.length > 1) {
        var next = [];
        for (var i = 0; i < level.length; i += 2) next.push(nodeOf(level[i], level[i + 1]));
        levels.push(next);
        level = next;
      }
      return levels;
    }
    function proofFor(levels, idx) {
      var path = [], i = idx;
      for (var l = 0; l < levels.length - 1; l++) {
        var sib = i % 2 === 0 ? i + 1 : i - 1;
        path.push({ hash: levels[l][sib], right: i % 2 === 0 });
        i = Math.floor(i / 2);
      }
      return path;
    }
    function rootFromProof(leaf, path) {
      var h = leaf;
      path.forEach(function (p) { h = p.right ? nodeOf(h, p.hash) : nodeOf(p.hash, h); });
      return h;
    }
    api.ui.segmented(api.panel, {
      label: { ar: 'السجل المطلوب إثباته', en: 'Record to prove' }, value: '3',
      options: [0, 1, 2, 3, 4, 5, 6, 7].map(function (i) { return { value: String(i), label: { ar: 'سجل ' + (i + 1), en: '#' + (i + 1) } }; }),
      onchange: function (v) { index = parseInt(v, 10); draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'عدّل السجل المختار', en: 'Tamper with the record' }, primary: true, onclick: function () { tamper(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر', en: 'Reset' }, onclick: function () { records = base.slice(); draw(); } });
    function tamper() { records[index] = records[index].replace(/ \d+$/, ' 999'); draw(); }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var levels = buildTree(records);
      var path = proofFor(levels, index);
      var root = levels[levels.length - 1][0];
      var recomputed = rootFromProof(leafOf(records[index]), path);
      var ok = CR.hex(root) === CR.hex(recomputed);
      var x = 26, y = 40, leafW = 46, gap = 4;
      levels.forEach(function (lvl, li) {
        var yy = y + (levels.length - 1 - li) * 44;
        var count = lvl.length;
        var totalW = count * leafW + (count - 1) * gap;
        var startX = x + (levels[0].length * (leafW + gap) - totalW) / 2;
        var nodeIdx = Math.floor(index / Math.pow(2, li));
        var sib = nodeIdx % 2 === 0 ? nodeIdx + 1 : nodeIdx - 1;
        lvl.forEach(function (hsh, i) {
          var isRoot = li === levels.length - 1;
          var onPath = li === 0 && i === index;
          var col = isRoot ? '#a78bfa' : (onPath ? '#5bd97a' : (li < levels.length - 1 && i === sib ? '#f7b23f' : '#2b3a52'));
          var bx = startX + i * (leafW + gap);
          CU.box(ctx, bx, yy, leafW, 26, col + '22', col + '66', 4);
          CU.label(ctx, CR.hex(hsh).slice(0, 4), bx + 9, yy + 17, col, { size: 8.5, mono: true });
        });
      });
      var yy2 = y + (levels.length - 1) * 44 + 34;
      CU.label(ctx, api.t('الجذر: ' + CR.hex(root).slice(0, 24) + '…', 'root: ' + CR.hex(root).slice(0, 24) + '…'), x, yy2, '#a78bfa', { size: 10 });
      yy2 += 22;
      CU.label(ctx, api.t('الإثبات: ' + path.length + ' هاش من السجل للجذر', 'proof: ' + path.length + ' hashes from record to root'), x, yy2, '#f7b23f', { size: 10 });
      yy2 += 22;
      var col2 = ok ? '#5bd97a' : '#ef6472';
      CU.label(ctx, ok ? api.t('✓ الإثبات سليم: السجل جوّا الشجرة', '✓ proof valid: the record is in the tree')
        : api.t('✗ الإثبات فشل: السجل اتغيّر', '✗ proof failed: the record changed'), x, yy2, col2, { size: 10 });
      mRoot.set('\u202A' + CR.hex(root).slice(0, 10) + '…\u202C');
      mRoot.tone('#a78bfa');
      mProof.set(path.length + api.t(' هاش', ' hashes'));
      mVerify.set(ok ? api.t('سليم', 'valid') : api.t('فشل', 'failed'));
      mVerify.tone(col2);
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الشجرة بتخلّي التحقق لوغاريتمي: log₂ n هاش بدل كل السجلات.',
      '<b>Takeaway:</b> the tree makes verification logarithmic: log₂ n hashes instead of every record.'));
    api.anim(function () { draw(); });
    draw();
  }
});
