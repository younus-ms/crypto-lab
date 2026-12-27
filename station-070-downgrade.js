LAB.define({
  id: 'downgrade', num: 70, category: 'attacks',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 4v12M7 11l5 5 5-5"/><path d="M4 20h16"/></svg>',
  title: { ar: 'هجوم التخفيض: خلي الضحية تختار الأضعف', en: 'Downgrade: make the victim pick the weaker option' },
  subtitle: { ar: 'الهجمات', en: 'Attacks' },
  card: { ar: 'المهاجم في النص بيحذف الخيارات القوية من قائمة التفاوض، فالطرفان يختاروا أضعف خيار متاح.', en: 'A man in the middle deletes the strong options from the negotiation, so both sides settle on the weakest one left.' },
  fact: {
    ar: 'في التفاوض كل طرف بيبعت قائمة قدراته. لو القائمة مش محمية، الوسيط يحذف كل حاجة قوية ويسيب أضعف خيار: TLS 1.0 بدل 1.3، RC4 بدل AES-GCM، أو RSA بدون سرّية أمامية. في TLS 1.3 الرسالة اللي فيها الخيارات بتبقى موقّعة داخل المصافحة، فأي تعديل بيكسر التوقيع. ده اللي منع تخفيض الإصدار في 1.3 بعد ما كان عملي في 1.2 وأقدم (POODLE وFREAK أمثلة حقيقية).',
    en: 'In a negotiation each side sends its capability list. If that list is not protected, the middlebox deletes everything strong and leaves the weakest option: TLS 1.0 instead of 1.3, RC4 instead of AES-GCM, or plain RSA without forward secrecy. In TLS 1.3 the capability list is signed inside the transcript, so any edit breaks the signature. That closed version downgrade in 1.3 after it was practical in 1.2 and older (POODLE and FREAK are real examples).'
  },
  tryThis: { ar: '<b>جرّب:</b> شغّل «المهاجم في النص» — الاتفاق بينزل لأضعف خيار. بعدين ثبّت حدًا أدنى وشوفه بيرفض.', en: '<b>Try this:</b> switch on the man in the middle and watch the agreement drop to the weakest option. Then pin a minimum and watch it refuse.' },
  schematic: false,
  source: { label: 'RFC 8446 Appendix E.1; POODLE CVE-2014-3566; FREAK CVE-2015-0204', url: 'https://www.rfc-editor.org/rfc/rfc8446' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var CLIENT = [
      { id: 'TLS 1.3 + AES-GCM', rank: 4, note: { ar: 'أقوى', en: 'strongest' } },
      { id: 'TLS 1.2 + AES-GCM', rank: 3, note: { ar: 'قوي', en: 'strong' } },
      { id: 'TLS 1.2 + CBC', rank: 2, note: { ar: 'أضعف', en: 'weaker' } },
      { id: 'TLS 1.0 + RC4', rank: 1, note: { ar: 'مكسور', en: 'broken' } }
    ];
    var mitm = false, minRank = 1, chosen = null, note = '';

    var mChosen = api.metric({ label: { ar: 'المتفق عليه', en: 'Agreed' } });
    var mRisk = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'المهاجم في النص', en: 'Man in the middle' }, value: false,
      onLabel: { ar: 'بيحذف القوي', en: 'strips strong' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { mitm = v; negotiate(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الحد الأدنى المقبول', en: 'Minimum accepted' }, value: '1',
      options: [{ value: '1', label: { ar: 'أي حاجة', en: 'anything' } }, { value: '2', label: { ar: 'CBC أو أعلى', en: 'CBC+' } }, { value: '4', label: { ar: '1.3 فقط', en: '1.3 only' } }],
      onchange: function (v) { minRank = parseInt(v, 10); negotiate(); }
    });
    CU.note(api.panel, api.t(
      '<b>نفس الفكرة في كل بروتوكول:</b> أي قائمة قدرات غير موقّعة قابلة للحذف. الحل: توقيع على المحادثة كلها (TLS 1.3) أو حد أدنى مثبّت في الكود.',
      '<b>The same idea everywhere:</b> an unsigned capability list can be edited. The fix is a signature over the whole transcript (TLS 1.3) or a minimum pinned in code.'));

    function negotiate() {
      var offered = CLIENT.filter(function (c) { return c.rank >= minRank; });
      if (mitm) {
        // الوسيط بيسيب أضعف خيار مسموح
        offered = offered.slice(-1);
      }
      if (!offered.length) { chosen = null; note = api.t('رفض: مفيش خيار مطابق للحد الأدنى', 'refused: nothing meets the minimum'); }
      else { chosen = offered[0]; note = ''; }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('قائمة العميل', 'client list'), x, y, '#93a6c0', { size: 10 });
      CLIENT.forEach(function (c, i) {
        var shown = c.rank >= minRank && (!mitm || c === CLIENT[CLIENT.length - 1]);
        var col = !shown ? '#3b4a63' : (c.rank >= 3 ? '#5bd97a' : (c.rank === 2 ? '#f7b23f' : '#ef6472'));
        CU.label(ctx, (shown ? '• ' : '× ') + c.id, x + 6, y + 20 + i * 18, col, { size: 9.5 });
      });

      y += 20 + CLIENT.length * 18 + 18;
      var col = chosen ? (chosen.rank >= 3 ? '#5bd97a' : (chosen.rank === 2 ? '#f7b23f' : '#ef6472')) : '#ef6472';
      CU.box(ctx, x, y, Math.min(430, w - 60), 34, col + '18', col + '55', 7);
      CU.label(ctx, chosen ? api.t('المتفق عليه: ' + chosen.id, 'agreed: ' + chosen.id) : note, x + 14, y + 22, col, { size: 10.5 });

      y += 50;
      if (chosen && chosen.rank === 1) {
        CU.label(ctx, api.t('RC4 مكسور عمليًا: البايتات الأولى بتسرّب، والـnonce المتكرر بيكسر التيار.',
          'RC4 is practically broken: early bytes leak and a repeated nonce breaks the stream.'), x, y, '#ef6472', { size: 9.5 });
      } else if (chosen && chosen.rank === 2) {
        CU.label(ctx, api.t('CBC في 1.2 معروف بأوراكل الحشو وهجمات الوقت (Lucky 13).',
          'CBC in 1.2 is known for padding oracles and timing attacks (Lucky 13).'), x, y, '#f7b23f', { size: 9.5 });
      } else if (chosen) {
        CU.label(ctx, api.t('AEAD مع سرّية أمامية — الاختيار الصح.', 'AEAD with forward secrecy: the right choice.'), x, y, '#5bd97a', { size: 9.5 });
      }

      mChosen.set(chosen ? chosen.id.replace('TLS ', '') : api.t('رفض', 'refused'));
      mChosen.tone(col);
      mRisk.set(chosen ? (chosen.rank >= 3 ? api.t('آمن', 'safe') : (chosen.rank === 2 ? api.t('ضعيف', 'weak') : api.t('مكسور', 'broken'))) : api.t('محمي', 'protected'));
      mRisk.tone(col);
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> «أقوى خيار متاح للطرفين» مش ضمان، لأن اللي بيحدد المتاح هو رسالة ممكن تتعدّل. وقّع المحادثة، أو ثبّت الحد الأدنى.',
      '<b>Takeaway:</b> “the strongest both support” is not a guarantee, because what is available comes from a message that can be edited. Sign the transcript, or pin the minimum.'));
    api.anim(function () { draw(); });
    negotiate();
  }
});
