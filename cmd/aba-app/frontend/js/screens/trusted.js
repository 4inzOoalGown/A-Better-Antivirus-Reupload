// Trusted: the programs ABA leaves alone (each rule with what it covers,
// and "Take back"), the programs that touched a bait and could be trusted
// (tick several, trust them: `aba learn`), learning mode at a glance, and a
// rule of your own (`aba ignore add`).
import { h, $, fill, ago, day, dayKind, baseName } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, button, toast, dialog, confirmDialog, field, tick, toggle, said, words } from '../ui.js';
import { t, tx, goT, goN, language } from '../i18n.js';
import { ex, unix } from '../os.js';

// The page's own check of a pattern (ABA checks it again, properly).
export function patternProblem(v) {
  if (!v) return t('pat.type');
  if (unix()) return unixPatternProblem(v);
  if (/[\u0000-\u001f"]/.test(v)) return t('pat.noQuotes');
  if (!/^([A-Za-z]:\\|\*\*\\)/.test(v)) return t('pat.full');
  if (/(^|\\)\.\.(\\|$)/.test(v)) return t('path.noDots');
  const name = v.split('\\').pop();
  if (!name || /^\*+(\.exe)?$/i.test(name) || name === '**') return t('pat.name');
  return '';
}

function unixPatternProblem(v) {
  if (!/^(\/|\*\*\/)/.test(v)) return t('pat.fullUnix');
  if (/[\u0000-\u001f"\\]/.test(v)) return t('pat.noQuotesUnix');
  if (/(^|\/)\.\.?(\/|$)/.test(v)) return t('path.noDots');
  const name = v.split('/').pop();
  if (!name || /^\*/.test(name) || name.replace(/[*?\[\]]/g, '').length < 3) return t('pat.name');
  return '';
}

export function createTrusted(app) {
  const el = $('#trusted');
  const sub = h('p');
  const addBtn = button(t('tr.addRule'), { icon: 'plus', cls: 'sm ice', onClick: () => addRule() });
  const rules = enter(h('div.panel.t-rules'), 'up', .25);
  const learnCard = enter(h('div.panel.t-learn'), 'right', .3), sugg = enter(h('div.panel.t-sugg'), 'right', .4);
  el.append(enter(h('div.hd', h('h1', t('nav.trusted')), sub, h('div.hd-btns', addBtn)), 'left', .1), rules, h('div.t-right', learnCard, sugg));

  let T = null, last = '';
  const picked = new Set(); let pickedFor = '';
  function update(data) {
    if (!data) return;
    const key = JSON.stringify(data); if (key === last) return; last = key; T = data;
    // the ticks start on the recommended ones, once per list of suggestions
    const ids = data.suggestions.map(x => x.id).join(',');
    if (ids !== pickedFor) { pickedFor = ids; picked.clear(); for (const x of data.suggestions) if (x.recommended) picked.add(x.id); }
    draw();
  }

  function draw() {
    const d = T;
    fill(sub, d.rules.length ? tx('tr.count', { n: d.rules.length, count: h('b', String(d.rules.length)) }) : t('tr.none'), ' ', d.builtin ? goN(d.builtin) : '');

    fill(rules, h('div.ph', h('h3', t('tr.leftAlone')), h('span.hint', t('tr.mayTouch'))),
      d.rules.length ? h('ul.tr-list', d.rules.map((r, i) => h('li.tr', { data: { rule: r.id }, vars: { '--k': i } },
        tile(r.tricks ? 'warn' : 'shield', r.tricks ? COLORS.amber : COLORS.green, 't-lg', { live: true }),
        h('div.tr-m', h('b', baseName(r.path) || r.path), h('p.mono.sel', r.path),
          h('div.tr-chips',
            r.signer ? h('span.chip', line('check'), ...tx('tr.signedBy', { signer: r.signer })) : r.sha256 ? h('span.chip', line('lock'), t('tr.exactFile')) : h('span.chip.warn', line('warn'), t('tr.anyFile')),
            r.baits.length ? h('span.chip', line('hook'), t('tr.only', { baits: r.baits.map(b => goT(b.label)).join(', ') })) : h('span.chip', line('hook'), t('tr.everyBait')),
            r.tricks ? h('span.chip.warn', line('warn'), t('tr.evenHiding')) : null,
            r.note ? h('span.chip.note', t('tr.note', { note: r.note })) : null)),
        button(t('tr.takeBack'), { cls: 'sm ghost', onClick: () => takeBack(r) }))))
        : h('div.t-empty', tile('shield', COLORS.dim, 't-xl'), h('b', t('tr.nothing')), h('p', t('tr.nothingSub'))));

    // learning mode, at a glance
    const lm = d.learning || {};
    learnCard.hidden = !lm.matters && !lm.on;
    const until = lm.until ? new Date(lm.until).toLocaleTimeString(language() === 'en' ? [] : language(), { hour: '2-digit', minute: '2-digit' }) : '';
    fill(learnCard, tile('eye', lm.on ? COLORS.ice : COLORS.dim, 't-lg', { live: true }),
      h('div', h('b', lm.on ? t('tr.learnOn') : t('tr.learnOff')),
        h('p', lm.on ? (lm.until ? t('tr.learnUntil', { kind: dayKind(lm.until), day: day(lm.until), time: until }) : t('tr.learnFor')) : t('tr.learnOffSub'))),
      h('button.lnk', { type: 'button', on: { click: () => app.go('settings', { tab: 'protection' }) } }, lm.on ? t('tr.change') : t('tr.turnOn'), line('chev')));

    // seen at the baits: tick several, trust them
    const n = d.suggestions.filter(x => picked.has(x.id)).length;
    const trustBtn = button(t('tr.trustN', { n }), { icon: 'shield', cls: 'primary sm', onClick: trustPicked });
    trustBtn.disabled = !n;
    fill(sugg, h('div.ph', h('h3', t('tr.seen')), h('span.hint', d.suggestions.length ? t('tr.tick') : '')),
      d.suggestions.length ? [h('ul.sg-list', d.suggestions.map((x, i) => {
        const tk = tick(picked.has(x.id), t('tr.trustOne', { program: x.program }), v => { if (v) picked.add(x.id); else picked.delete(x.id); draw(); });
        return h('li.sg', { class: picked.has(x.id) ? 'on' : '', data: { sugg: x.id }, vars: { '--k': i } }, tk,
          h('div.sg-m', h('b', x.program), h('p.mono', x.path),
            h('p.sg-why', x.signer ? [line('check'), ...tx('tr.signedBy', { signer: h('b', x.signer) })] : h('span.redt', line('warn'), t('tr.unsigned'))),
            h('p.sg-n', t('tr.touched', { baits: x.baits.map(b => goT(b.label)).join(', ') || t('tr.aBait'), n: x.count, last: ago(x.last) }))));
      })), h('div.sg-foot', h('p', n ? t('tr.willLeave', { n }) : t('tr.noneTicked')), trustBtn)]
        : h('div.t-empty', tile('eye', COLORS.dim, 't-xl'), h('b', t('tr.noSugg')), h('p', t('tr.noSuggSub'))));
  }

  async function takeBack(r) {
    await confirmDialog(t('tr.takeBackQ', { name: baseName(r.path) || t('tr.it') }), [t('tr.takeBack1'), r.path],
      { yes: t('tr.takeItBack'), icon: 'shield', color: COLORS.amber, doIt: async () => { const res = await app.bridge.act('ignore-remove', r.id); if (res.ok) { toast(words(res, t('tr.takenBack'), ''), 'ok'); app.reload('trusted'); } return res; } });
  }
  async function trustPicked() {
    const ids = T.suggestions.filter(x => picked.has(x.id)).map(x => x.id); if (!ids.length) return;
    const r = await app.bridge.act('learn-trust', '', ids.join(','));
    if (said(r, t('tr.trusted', { n: ids.length }), t('tr.cantTrust'))) app.reload('trusted');
  }

  // a rule of your own
  function addRule() {
    const path = field(t('tr.theProgram'), { placeholder: ex.program(), mono: true, max: 400, check: patternProblem,
      hint: ex.programHint() });
    const signer = field(t('tr.signerField'), { placeholder: 'Backup Corp', max: 200, check: v => /[\r\n"]/.test(v) ? t('tr.oneLineNoQuotes') : '' });
    const note = field(t('tr.noteField'), { placeholder: t('tr.notePlaceholder'), max: 200, check: v => /[\r\n]/.test(v) ? t('tr.oneLine') : '' });
    let tricks = false;
    const warnBox = h('div.ar-warn', { hidden: true }, line('warn'), h('p', h('b', t('tr.sure')), ' ', t('tr.sureText')));
    const tr = toggle(false, t('tr.hiding'), async v => { tricks = v; warnBox.hidden = !v; return true; });
    const err = h('p.dlg-err', { role: 'alert', hidden: true });
    const save = button(t('tr.trustIt'), { icon: 'shield', cls: 'primary sm', onClick: async () => {
      err.hidden = true;
      if (!path.ok() || !signer.ok() || !note.ok()) return;
      const r = await app.bridge.act('ignore-add', '', JSON.stringify({ path: path.value, signer: signer.value, note: note.value, allowTricks: tricks }));
      if (!r.ok) { fill(err, words(r, '', t('tr.didntTake'))); err.hidden = false; return; }
      dlg.close(); toast(words(r, t('tr.leftAloneNow'), ''), 'ok'); app.reload('trusted');
    } });
    const dlg = dialog(t('tr.dlgTitle'), [
      h('p.dlg-note', t('tr.dlgNote')),
      path.el, h('div.pf-row', signer.el, note.el),
      h('div.ar-tricks', tr, h('div', h('b', t('tr.hiding')), h('p', t('tr.hidingSub')))), warnBox, err,
      h('div.cf-btns', button(t('ui.cancel'), { cls: 'sm', onClick: async () => dlg.close() }), save)], { wide: true });
    path.input.focus();
  }

  return { el, update, addRule };
}
