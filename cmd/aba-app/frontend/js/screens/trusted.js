// Trusted: the programs ABA leaves alone (each rule with what it covers,
// and "Take back"), the programs that touched a bait and could be trusted
// (tick several, trust them: `aba learn`), learning mode at a glance, and a
// rule of your own (`aba ignore add`).
import { h, $, fill, ago, day, plural, baseName } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, button, toast, dialog, confirmDialog, field, tick, toggle, said, spinner } from '../ui.js';
import { ex, unix } from '../os.js';

// The page's own check of a pattern (ABA checks it again, properly).
export function patternProblem(v) {
  if (!v) return 'Type the program’s path.';
  if (unix()) return unixPatternProblem(v);
  if (/[\u0000-\u001f"]/.test(v)) return 'No quotes or line breaks.';
  if (!/^([A-Za-z]:\\|\*\*\\)/.test(v)) return 'A full path: C:\\… (or **\\ to match it in any folder).';
  if (/(^|\\)\.\.(\\|$)/.test(v)) return 'No “..” in it.';
  const name = v.split('\\').pop();
  if (!name || /^\*+(\.exe)?$/i.test(name) || name === '**') return 'Name the program: a pattern for every program would trust anything.';
  return '';
}

function unixPatternProblem(v) {
  if (!/^(\/|\*\*\/)/.test(v)) return 'A full path: /… (or **/ to match it in any folder).';
  if (/[\u0000-\u001f"\\]/.test(v)) return 'No quotes, \\ or line breaks.';
  if (/(^|\/)\.\.?(\/|$)/.test(v)) return 'No “..” in it.';
  const name = v.split('/').pop();
  if (!name || /^\*/.test(name) || name.replace(/[*?\[\]]/g, '').length < 3) return 'Name the program: a pattern for every program would trust anything.';
  return '';
}

export function createTrusted(app) {
  const el = $('#trusted');
  const sub = h('p');
  const addBtn = button('Add a rule', { icon: 'plus', cls: 'sm ice', onClick: () => addRule() });
  const rules = enter(h('div.panel.t-rules'), 'up', .25);
  const learnCard = enter(h('div.panel.t-learn'), 'right', .3), sugg = enter(h('div.panel.t-sugg'), 'right', .4);
  el.append(enter(h('div.hd', h('h1', 'Trusted'), sub, h('div.hd-btns', addBtn)), 'left', .1), rules, h('div.t-right', learnCard, sugg));

  let T = null, last = '';
  const picked = new Set(); let pickedFor = '';
  function update(t) {
    if (!t) return;
    const key = JSON.stringify(t); if (key === last) return; last = key; T = t;
    // the ticks start on the recommended ones, once per list of suggestions
    const ids = t.suggestions.map(s => s.id).join(',');
    if (ids !== pickedFor) { pickedFor = ids; picked.clear(); for (const s of t.suggestions) if (s.recommended) picked.add(s.id); }
    draw();
  }

  function draw() {
    const t = T;
    fill(sub, t.rules.length ? [h('b', String(t.rules.length)), ` program${t.rules.length === 1 ? '' : 's'} left alone on purpose. `] : 'No programs are trusted yet. ', t.builtin || '');

    fill(rules, h('div.ph', h('h3', 'Left alone'), h('span.hint', 'What each one may touch')),
      t.rules.length ? h('ul.tr-list', t.rules.map((r, i) => h('li.tr', { data: { rule: r.id }, vars: { '--k': i } },
        tile(r.tricks ? 'warn' : 'shield', r.tricks ? COLORS.amber : COLORS.green, 't-lg', { live: true }),
        h('div.tr-m', h('b', baseName(r.path) || r.path), h('p.mono.sel', r.path),
          h('div.tr-chips',
            r.signer ? h('span.chip', line('check'), 'Signed by ', r.signer) : r.sha256 ? h('span.chip', line('lock'), 'This exact file') : h('span.chip.warn', line('warn'), 'Any file at this path'),
            r.baits.length ? h('span.chip', line('hook'), 'Only ', r.baits.map(b => b.label).join(', ')) : h('span.chip', line('hook'), 'Every bait'),
            r.tricks ? h('span.chip.warn', line('warn'), 'Even when it hides how it reads') : null,
            r.note ? h('span.chip.note', '“', r.note, '”') : null)),
        button('Take back', { cls: 'sm ghost', onClick: () => takeBack(r) }))))
        : h('div.t-empty', tile('shield', COLORS.dim, 't-xl'), h('b', 'Nothing is trusted'), h('p', 'When a program of yours touches a bait, “It’s mine” trusts it. Or tick it on the right once it shows up there.')));

    // learning mode, at a glance
    const lm = t.learning || {};
    learnCard.hidden = !lm.matters && !lm.on;
    fill(learnCard, tile('eye', lm.on ? COLORS.ice : COLORS.dim, 't-lg', { live: true }),
      h('div', h('b', lm.on ? 'Learning mode is on' : 'Learning mode is off'),
        h('p', lm.on ? `Until ${day(lm.until)}${lm.until ? ', ' + new Date(lm.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''}: suspicious programs are noted here instead of stopped.` : 'Programs that touch baits are stopped as usual.')),
      h('button.lnk', { type: 'button', on: { click: () => app.go('settings', { tab: 'protection' }) } }, lm.on ? 'Change' : 'Turn on', line('chev')));

    // seen at the baits: tick several, trust them
    const n = t.suggestions.filter(s => picked.has(s.id)).length;
    const trustBtn = button(n ? `Trust ${n === 1 ? 'it' : 'these ' + n}` : 'Trust', { icon: 'shield', cls: 'primary sm', onClick: trustPicked });
    trustBtn.disabled = !n;
    fill(sugg, h('div.ph', h('h3', 'Seen at the baits'), h('span.hint', t.suggestions.length ? 'Tick the ones that are yours' : '')),
      t.suggestions.length ? [h('ul.sg-list', t.suggestions.map((s, i) => {
        const tk = tick(picked.has(s.id), 'Trust ' + s.program, v => { if (v) picked.add(s.id); else picked.delete(s.id); draw(); });
        return h('li.sg', { class: picked.has(s.id) ? 'on' : '', data: { sugg: s.id }, vars: { '--k': i } }, tk,
          h('div.sg-m', h('b', s.program), h('p.mono', s.path),
            h('p.sg-why', s.signer ? [line('check'), 'Signed by ', h('b', s.signer)] : h('span.redt', line('warn'), 'Unsigned: nobody vouches for this file. Trust it only if you know exactly what it is.')),
            h('p.sg-n', `Touched ${s.baits.map(b => b.label).join(', ') || 'a bait'}: ${plural(s.count, 'time')}, last ${ago(s.last)}.`)));
      })), h('div.sg-foot', h('p', n ? `ABA will leave ${n === 1 ? 'it' : 'them'} alone, for the baits ${n === 1 ? 'it' : 'they'} touched.` : 'Nothing ticked.'), trustBtn)]
        : h('div.t-empty', tile('eye', COLORS.dim, 't-xl'), h('b', 'Nothing to suggest'), h('p', 'Programs of yours that touch a bait show up here, so you can trust them in one go.')));
  }

  async function takeBack(r) {
    await confirmDialog(`Take back trust in ${baseName(r.path) || 'it'}?`, ['ABA watches it again: if it goes for a bait, it’s caught like anything else.', r.path],
      { yes: 'Take it back', icon: 'shield', color: COLORS.amber, doIt: async () => { const res = await app.bridge.act('ignore-remove', r.id); if (res.ok) { toast(res.message || 'Taken back.', 'ok'); app.reload('trusted'); } return res; } });
  }
  async function trustPicked() {
    const ids = T.suggestions.filter(s => picked.has(s.id)).map(s => s.id); if (!ids.length) return;
    const r = await app.bridge.act('learn-trust', '', ids.join(','));
    if (said(r, `Trusted ${plural(ids.length, 'program')}.`, "Couldn't trust them.")) app.reload('trusted');
  }

  // a rule of your own
  function addRule() {
    const path = field('The program', { placeholder: ex.program(), mono: true, max: 400, check: patternProblem,
      hint: ex.programHint() });
    const signer = field('Only when signed by (optional)', { placeholder: 'Backup Corp', max: 200, check: v => /[\r\n"]/.test(v) ? 'One line, no quotes.' : '' });
    const note = field('A note for yourself (optional)', { placeholder: 'my backup', max: 200, check: v => /[\r\n]/.test(v) ? 'One line.' : '' });
    let tricks = false;
    const warnBox = h('div.ar-warn', { hidden: true }, line('warn'), h('p', h('b', 'Only for a program you’re sure about. '),
      'Stealers read files in ways meant to slip past watchers. With this on, ABA lets this program do that too, so a stealer that hides behind its name or path would get through.'));
    const tr = toggle(false, 'Also when it reads in ways that look like hiding', async v => { tricks = v; warnBox.hidden = !v; return true; });
    const err = h('p.dlg-err', { role: 'alert', hidden: true });
    const save = button('Trust it', { icon: 'shield', cls: 'primary sm', onClick: async () => {
      err.hidden = true;
      if (!path.ok() || !signer.ok() || !note.ok()) return;
      const r = await app.bridge.act('ignore-add', '', JSON.stringify({ path: path.value, signer: signer.value, note: note.value, allowTricks: tricks }));
      if (!r.ok) { err.textContent = r.message || "ABA didn't take it."; err.hidden = false; return; }
      d.close(); toast(r.message || 'ABA leaves it alone from now on.', 'ok'); app.reload('trusted');
    } });
    const d = dialog('Trust a program', [
      h('p.dlg-note', 'ABA leaves it alone when it touches a bait. For programs of yours that read many files: backup, sync, search.'),
      path.el, h('div.pf-row', signer.el, note.el),
      h('div.ar-tricks', tr, h('div', h('b', 'Also when it reads in ways that look like hiding'), h('p', 'Off unless you know you need it.'))), warnBox, err,
      h('div.cf-btns', button('Cancel', { cls: 'sm', onClick: async () => d.close() }), save)], { wide: true });
    path.input.focus();
  }

  return { el, update, addRule };
}
