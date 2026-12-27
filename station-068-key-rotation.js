LAB.define({
  id: 'key-rotation', num: 68, category: 'defenses',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M20 8a8 8 0 10-1 6"/><path d="M20 3v5h-5"/></svg>',
  title: { ar: 'تدوير المفاتيح: من غير إعادة تشفير كل حاجة', en: 'Key rotation without re-encrypting everything' },
  subtitle: { ar: 'الدفاعات', en: 'Defenses' },
  card: { ar: 'مفتاح بيانات لكل سجل، ومفتاح رئيسي بيلفّه. تدوير الرئيسي = إعادة تشفير المفاتيح الصغيرة بس.', en: 'A data key per record, wrapped by a master key. Rotating the master means re-wrapping the small keys only.' },
  fact: {
    ar: 'تشفير المغلف: كل سجل بيتشفّر بمفتاح بيانات عشوائي (DEK)، والـDEK بيتخزن مشفّرًا بالمفتاح الرئيسي (KEK). لما الرئيسي يتدوّر، بتفك الـDEK بالقديم وتقفله بالجديد — السجلات ما بتتلمسش. وكل مفتاح ليه رقم إصدار مخزّن معه عشان تعرف بأي مفتاح تفك. من غير الإصدارات، التدوير بيبقى تخمين.',
    en: 'Envelope encryption: each record is encrypted with a random data key (DEK), and the DEK is stored encrypted under a master key (KEK). When the master rotates you unwrap each DEK with the old key and wrap it with the new one; the records are untouched. Every key carries a version stored with the data so you know which key unwraps what. Without versions, rotation is guesswork.'
  },
  tryThis: { ar: '<b>جرّب:</b> «دوّر المفتاح الرئيسي» — السجلات ما اتغيّرتش، والمفاتيح الصغيرة بس اتغلّفت من جديد.', en: '<b>Try this:</b> rotate the master key: records do not change, only the data keys are re-wrapped.' },
  schematic: false,
  source: { label: 'NIST SP 800-57 Part 1 Rev.5 §5.3; envelope encryption practice', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var masters = [{ v: 1, key: CR.sha256(CR.utf8('master-key-1')).slice(0, 16) }];
    var records = [];
    var texts = ['salary=4200', 'iban=EG38xxxx', 'note=annual review'];

    function newDek() { return CR.sha256(CR.rand(16)).slice(0, 16); }

    texts.forEach(function (t, i) {
      var dek = newDek();
      var ct = CR.cbcEncrypt(CR.utf8(t), dek, CR.zeros(16));
      records.push({ id: i, ct: ct, dekWrapped: CR.cbcEncrypt(dek, masters[0].key, CR.zeros(16)), keyVer: 1 });
    });

    var mVer = api.metric({ label: { ar: 'إصدار المفتاح', en: 'Master version' } });
    var mRewrapped = api.metric({ label: { ar: 'مفاتيح أُعيد لفّها', en: 'Keys re-wrapped' } });
    var mRecords = api.metric({ label: { ar: 'سجلات اتعاد تشفيرها', en: 'Records re-encrypted' } });

    api.ui.button(api.panel, { label: { ar: 'دوّر المفتاح الرئيسي', en: 'Rotate the master key' }, primary: true, onclick: function () { rotate(); } });
    CU.note(api.panel, api.t(
      '<b>الملاحظة المهمة:</b> النص المشفّر لكل سجل بيفضل زي ما هو — اللي بيتغيّر هو غلاف مفتاح البيانات. عشان كده التدوير رخيص.',
      '<b>The point:</b> each record ciphertext stays exactly the same; only the wrapper around its data key changes. That is why rotation is cheap.'));

    function rotate() {
      var v = masters.length + 1;
      masters.push({ v: v, key: CR.sha256(CR.utf8('master-key-' + v)).slice(0, 16) });
      var old = masters[masters.length - 2];
      records.forEach(function (r) {
        var dek = CR.cbcDecrypt(r.dekWrapped, old.key, CR.zeros(16));
        r.dekWrapped = CR.cbcEncrypt(dek, masters[masters.length - 1].key, CR.zeros(16));
        r.keyVer = v;
      });
      st._rewrapped = (st._rewrapped || 0) + records.length;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('المفتاح الرئيسي (KEK) — الإصدار ' + masters.length, 'master key (KEK) — version ' + masters.length), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, masters[masters.length - 1].key.slice(0, 12), { cw: 24, ch: 15, cols: 12, size: 8, color: '#a78bfa' });

      y += 46;
      records.forEach(function (r, i) {
        CU.label(ctx, api.t('سجل ' + (i + 1), 'record ' + (i + 1)), x, y + 12 + i * 44, '#93a6c0', { size: 9.5 });
        CU.hexGrid(ctx, x + 60, y + i * 44, r.ct.slice(0, 8), { cw: 22, ch: 14, cols: 8, size: 7.5, color: '#37d6c2' });
        CU.label(ctx, api.t('مفتاح ملفوف', 'wrapped key'), x + 60, y + 20 + i * 44, '#6b7f99', { size: 8 });
        CU.hexGrid(ctx, x + 140, y + 8 + i * 44, r.dekWrapped.slice(0, 8), { cw: 22, ch: 14, cols: 8, size: 7.5, color: '#f7b23f' });
        CU.label(ctx, 'v' + r.keyVer, x + 330, y + 20 + i * 44, '#6b7f99', { size: 8.5 });
      });

      y += records.length * 44 + 20;
      CU.label(ctx, api.t('النص المشفّر لكل سجل ثابت من أول لحظة — الغلاف بس بيتغيّر',
        'each record ciphertext is fixed from the start; only the wrapper changes'), x, y, '#6b7f99', { size: 9.5 });

      mVer.set('v' + masters.length);
      mVer.tone('#a78bfa');
      mRewrapped.set(String(st._rewrapped || 0));
      mRewrapped.tone('#f7b23f');
      mRecords.set('0');
      mRecords.tone('#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> افصل مفتاح البيانات عن المفتاح الرئيسي، واحفظ الإصدار مع كل سجل. التدوير بيبقى عملية صغيرة، مش مشروع.',
      '<b>Takeaway:</b> separate the data key from the master and store the version with each record. Rotation becomes a small operation, not a project.'));
    api.anim(function () { draw(); });
    draw();
  }
});
