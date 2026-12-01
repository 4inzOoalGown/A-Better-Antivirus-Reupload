// The full report: the timeline, what to do now, where it was sending, what
// left the PC, the files it packed, the program, and the evidence. Where ABA
// doesn't know, it says so. All of it is the caught program's own strings:
// text only.
//
// The report's findings (ABA's autopsy: its headline, steps, notes, the
// whole text) are written by the service in English; in another language
// they're shown as they are, marked English (goN), under the page's own words.
import { h, s, $, fill, bytes, offset, span, clock, dayTime, baseName, cap, clamp, now } from '../dom.js';
import { tile, line, COLORS, alertIcon } from '../icons.js';
import { button, spinner, copyButton, toast, dialog, confirmDialog, words, tick } from '../ui.js';
import { reduced } from '../gfx.js';
import { didWhat, eventLabel, gist, signedBy } from './caught.js';
import { t, tx, goT, goN, language } from '../i18n.js';

const WHERE = { memory: 'where.memory', file: 'where.file', 'memory+file': 'where.both', connection: 'where.connection' };
const ADDR = {
  'discord-webhook': ['discord', 'addr.discord', 'addr.thiefReads'],
  'telegram-bot': ['telegram', 'addr.telegram', 'addr.thiefReads'],
  url: ['globe', 'addr.url', ''],
  connection: ['up', 'addr.connection', ''],
};

// "Kill X: it's still frozen." -> a title and the rest. The words stay as
// they are (only a first letter is capitalised, never an address).
const capWord = w => /^[a-z]+:\/\//.test(w) ? w : cap(w);
function splitStep(w) {
  let i = w.indexOf(': ');
  if (i > 0 && i < 64) return [w.slice(0, i), capWord(w.slice(i + 2))];
  i = w.indexOf(', then ');
  if (i > 0 && i < 64) return [w.slice(0, i), capWord(w.slice(i + 2))];
  return w.length > 64 ? ['', w] : [w, ''];
}
// (from the English words, whatever language they're shown in)
function stepIcon(w) {
  if (/chrome/i.test(w)) return ['chrome', COLORS.amber];
  if (/discord/i.test(w)) return ['discord', COLORS.ice];
  if (/telegram/i.test(w)) return ['telegram', COLORS.ice];
  if (/crypto|wallet|seed/i.test(w)) return ['wallet', COLORS.green];
  if (/password|sign out|log ?out|2fa/i.test(w)) return ['key', COLORS.ink];
  if (/offline|internet/i.test(w)) return ['netoff', COLORS.red];
  if (/scan|defender|reset/i.test(w)) return ['shield', COLORS.green];
  return null;
}
const panel = (cls, title, hint, ...kids) => h('div.panel', { class: cls, data: { reveal: '1' } }, h('div.ph', h('h3', title), hint ? (hint instanceof Node ? hint : h('span.hint', hint)) : null), ...kids);
// a list of what the service wrote (English, unless the catalog has it)
const list = (items, cls = '') => h('ul.r-list', { class: cls }, items.map(w => h('li', typeof w === 'string' ? goN(w) : w)));

export function createReport(app) {
  const el = $('#report'); const wrap = h('div.r-wrap'); el.append(wrap);
  el.addEventListener('scroll', () => app.setScroll(el.scrollTop), { passive: true });
  const io = new IntersectionObserver(es => { for (const e of es) if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } }, { root: el, rootMargin: '0px 0px -60px 0px' });
  let A = null, last = '', flows = [], flowBox = null, flowData = null;

  /* ---- the timeline ---- */
  function timeline(a, r) {
    const tl = r.timeline; if (!tl.length) return null;
    const fz = tl.find(e => e.kind === 'frozen'); let before = tl.filter(e => e !== fz);
    const max = fz ? 5 : 6; let dropped = 0;
    if (before.length > max) { // keep the start, the bait and what was bad; then the rest in order
      const keep = new Set(before.filter(e => e.kind === 'start' || e.kind === 'bait' || e.bad).slice(0, max));
      for (const e of before) { if (keep.size >= max) break; keep.add(e); }
      dropped = before.length - keep.size; before = before.filter(e => keep.has(e));
    }
    const dur = (fz || tl[tl.length - 1]).offsetMs - tl[0].offsetMs;
    const split = fz ? 76 : 100, step = (split - 2) / Math.max(1, before.length);
    const ico = e => e.kind === 'start' ? ['virus', COLORS.red] : e.kind === 'bait' ? ['hook', COLORS.amber] : e.kind === 'send' ? ['up', e.bad ? COLORS.red : COLORS.amber]
      : [/cookie/i.test(e.label) ? 'cookie' : /password|login|key/i.test(e.label) ? 'key' : /wallet/i.test(e.label) ? 'wallet' : 'doc', e.bad ? COLORS.red : COLORS.amber];
    const revs = before.map((e, i) => {
      const [n, c] = ico(e);
      return h('div.rev', { class: e.kind === 'start' ? '' : e.kind === 'bait' ? 'amber' : e.bad ? 'red' : 'amber', vars: { left: (2 + i * step) + '%', width: `calc(${step}% - 14px)`, '--k': i } },
        tile(n, c), h('time', e.kind === 'start' ? clock(e.at, true) : offset(e.offsetMs)), h('b', eventLabel(a, e)), e.detail ? h('p', e.detail) : null);
    });
    if (fz) revs.push(h('div.rev.ice', { vars: { left: (split + 2) + '%', width: `calc(${100 - split - 4}%)`, '--k': before.length } }, tile('snow', COLORS.ice), h('time', offset(fz.offsetMs)), h('b', eventLabel(a, fz)),
      h('p', a.frozenNow ? (a.cutOff ? t('tl.internetCut') : t('tl.stillHeld')) : a.outcome === 'killed' ? t('tl.killedSince') : t('tl.letGoSince'))));
    const svg = s('svg', { class: 'rt-line', viewBox: '0 0 1200 8', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, s('path', { d: 'M0 4H1200', pathLength: 100 }));
    return panel('r-time', dur >= 1000 && before.length > 1 ? t('tl.mattered', { dur: span(dur, true) }) : t('tl.whatHappened'), dayTime(r.baitAt || a.time),
      h('div.rt', { vars: { '--split': split + '%' } }, h('div.rt-free'), fz ? h('div.rt-ice', line('snow')) : null, svg, revs),
      dropped ? h('p.fine', t('tl.dropped', { n: dropped })) : null);
  }

  /* ---- what to do ---- */
  // a.todo: the steps with their ticks (Act step-done / step-undo, kept by
  // ABA: they're there after a restart, and in `aba alerts show`).
  function todo(a, r) {
    const T = a.todo && a.todo.steps.length ? a.todo : null;
    const steps = T ? T.steps : (r && r.steps.length ? r.steps : a.checklist).map(w => ({ id: '', text: w, done: false }));
    if (!steps.length) return null;
    const urgent = T ? T.urgent : r && r.steps.length ? r.stepsUrgent : a.tier === 'critical';
    const count = h('span.hint.td-count', { 'aria-live': 'polite' });
    const tally = () => { const n = steps.filter(x => x.done).length; count.textContent = t('todo.done', { n, total: steps.length }); count.classList.toggle('all', n === steps.length); };
    const items = steps.map((st, i) => {
      const shown = goT(st.text), en = shown === st.text && language() !== 'en';
      const [title, rest] = splitStep(shown); const ic = stepIcon(st.text);
      const kill = /^kill /i.test(st.text) && a.buttons.includes('kill') ? button(t('btn.kill'), { icon: 'x', cls: 'kill sm', onClick: async () => { const res = await app.answer(a, 'kill'); toast(words(res, t('btn.done.kill'), t('ui.didntWork')), res.ok ? 'ok' : 'bad'); } }) : null;
      const li = h('li', { class: st.done ? 'done' : '' });
      // The number is the tick: click it (or Space on it) when the step is done.
      const num = st.id ? h('button.num.tickn', { type: 'button', role: 'checkbox', 'aria-checked': String(st.done), 'aria-label': t('todo.tick', { step: title || rest }) }, h('span', String(i + 1)), line('check'))
        : h('span.num', String(i + 1));
      if (st.id) num.addEventListener('click', async () => {
        if (num.disabled) return;
        const want = !st.done; num.disabled = true;
        const set = v => { st.done = v; li.classList.toggle('done', v); num.setAttribute('aria-checked', String(v)); tally(); };
        set(want); // at once; back if ABA says no
        const res = await app.bridge.act(want ? 'step-done' : 'step-undo', a.id, st.id);
        num.disabled = false;
        if (!res.ok) { set(!want); toast(words(res, '', t('todo.cantSave')), 'bad'); return; }
        app.refreshAlert(a.id);
      });
      fill(li, num, h('div', en ? { lang: 'en' } : null, title ? h('b', title) : null, rest ? h('p', { class: title ? '' : 'solo' }, rest) : null), kill || (ic ? tile(ic[0], ic[1]) : null));
      return li;
    });
    if (T) tally();
    return panel('r-todo', urgent ? t('todo.now') : t('todo.safe'), T ? count : null, h('ol', items));
  }

  /* ---- where it was sending ---- */
  // A Discord webhook can be shut down from here (Act webhook-delete with
  // the address's number: the page never sends the address); a Telegram bot
  // can only be reported (Act bot-report writes the report to send).
  const TD = {
    deleted: ['check', 'good', 'td.deleted'],
    'already-gone': ['check', 'good', 'td.gone'],
    failed: ['warn', 'bad', 'td.failed'],
    'rate-limited': ['history', 'warn', 'td.wait'],
  };
  const doneTD = x => x && (x.state === 'deleted' || x.state === 'already-gone');
  async function shutDown(a, x) {
    const res = await confirmDialog(t('td.ask'), [t('td.ask1'), t('td.ask2')],
      { yes: t('td.yes'), icon: 'discord', color: COLORS.red, doIt: () => app.bridge.act('webhook-delete', a.id, String(x.n)).then(r => ({ ...r, ok: true, said: r })) });
    if (!res) return;
    const r = res.said || res;
    toast(words(r, t('td.deletedToast'), t('td.failedToast')), r.ok ? 'ok' : 'bad');
    await app.refreshAlert(a.id);
  }
  async function reportBot(a, x) {
    const r = await app.bridge.act('bot-report', a.id, String(x.n));
    const rep = r.ok && r.details && r.details.report;
    if (!rep || typeof rep.body !== 'string') { toast(words(r, '', t('bot.cantWrite')), 'bad'); return; }
    const row = (label, text) => h('div.br-row', h('span.br-l', label), h('span.br-v.sel', text), copyButton(app.bridge, () => text, t('ui.copy'), 'sm ghost'));
    dialog(t('bot.title'), [
      h('p.dlg-note', t('bot.note')),
      row(t('bot.to'), String(rep.to || '')), row(t('bot.subject'), String(rep.subject || '')),
      h('div.bf', h('div.bf-h', h('b', t('bot.message')), copyButton(app.bridge, () => rep.body, t('ui.copyIt'), 'sm ghost')), h('pre.well.sel', { tabindex: '0', lang: 'en' }, rep.body)),
      h('ul.r-list.br-notes', (Array.isArray(rep.notes) ? rep.notes : []).map(w => h('li', goN(String(w)))),
        h('li', t('bot.noKey'))),
    ], { wide: true });
  }
  function takedownLine(x) {
    const td = x.takedown; if (!td) return null;
    const [ic, tone, word] = TD[td.state] || TD.failed;
    const wait = td.state === 'rate-limited' && td.retryAt ? [' ', t('td.tryAfter', { time: clock(td.retryAt) })] : null;
    return h('div.td-state', { class: tone, role: 'status' }, line(ic), h('div', h('b', t(word)), h('p', goN(td.words), wait), h('small', dayTime(td.time))));
  }
  function hookButtons(a, x, small) {
    if (x.action === 'shutdown' && !doneTD(x.takedown)) {
      const again = x.takedown && x.takedown.state !== 'deleted';
      const early = x.takedown && x.takedown.state === 'rate-limited' && x.takedown.retryAt && new Date(x.takedown.retryAt) > now();
      const b = button(again ? t('td.again') : small ? t('td.short') : t('td.long'), { icon: 'power', cls: (small ? 'sm ghost ' : 'sm ') + 'shut', onClick: () => { shutDown(a, x); } }); // (the question shows it working, not the button)
      if (early) { b.disabled = true; b.title = t('td.wait'); }
      return b;
    }
    if (x.action === 'report') return button(small ? t('bot.short') : t('bot.long'), { icon: 'megaphone', cls: (small ? 'sm ghost ' : 'sm ') + 'shut', onClick: () => reportBot(a, x) });
    return null;
  }
  function sending(a, r) {
    const rows = [];
    if (a.mine) {
      if (a.mine.pool) rows.push({ icon: 'pick', color: COLORS.amber, title: t('send.pool'), sub: t('send.poolSub'), value: a.mine.pool, hint: t('send.poolHint') });
      if (a.mine.wallet) rows.push({ icon: 'wallet', color: COLORS.red, title: t('send.mineWallet'), sub: a.mine.agent ? t('send.miner', { agent: a.mine.agent }) : '', value: a.mine.wallet });
    }
    const w = (a.clipper && a.clipper.wallet) || (r && r.attackerWallet);
    if (w) {
      const note = (a.clipper && a.clipper.note) || (r && r.walletNote);
      rows.push({ icon: 'wallet', color: COLORS.red, title: t('send.attacker'), sub: note ? goN(cap(note) + '.') : t('send.swappedIn'), value: w });
    }
    // A webhook first (it can be shut down from here), then a bot, connections, the rest.
    const rank = { 'discord-webhook': 0, 'telegram-bot': 1, connection: 2 };
    const ads = (r ? r.addresses : []).map((ad, i) => [ad, i]).sort((x, y) => ((rank[x[0].kind] ?? 3) - (rank[y[0].kind] ?? 3)) || (x[1] - y[1])).map(x => x[0]);
    for (const ad of ads) {
      const [icon, title, sub] = ADDR[ad.kind] || ADDR.url;
      rows.push({ kind: ad.kind, icon, color: ad.kind === 'url' || ad.kind === 'connection' ? COLORS.amber : COLORS.red, title: ADDR[ad.kind] ? t(title) : (ad.label ? goT(ad.label) : t(title)), sub: sub ? t(sub) : (ad.shareable ? '' : t('send.yourOwn')), value: ad.value, hint: WHERE[ad.where] ? t(WHERE[ad.where]) : '',
        n: ad.n, action: ad.action || '', takedown: ad.takedown || null });
    }
    if (!rows.length) return null;
    const [first, ...rest] = rows;
    // Only web addresses found in it: that's a lead, not where it sent.
    const sure = a.mine || w || first.kind !== 'url';
    const gone = doneTD(first.takedown);
    const why = first.action === 'shutdown' && !gone ? h('p.fine.hook-why', t('send.whyShut'))
      : first.action === 'report' ? h('p.fine.hook-why', t('send.whyReport')) : null;
    return panel('r-hook', a.mine ? t('send.mining') : sure ? t('send.sending') : t('send.found'), sure ? first.hint : t('send.leads'),
      h('div.hook-row', { class: gone ? 'gone' : '' }, tile(first.icon, gone ? COLORS.dim : first.color, 't-lg', { live: !gone }), h('div', h('b', first.title), first.sub ? h('p', first.sub) : null)),
      h('div.well.url.sel', { class: gone ? 'struck' : '' }, first.value),
      h('div.hook-btns', copyButton(app.bridge, () => first.value), hookButtons(a, first, false)),
      takedownLine(first), why,
      rest.length ? h('div.hook-more', rest.slice(0, 3).map(x => h('div.hm', { class: doneTD(x.takedown) ? 'gone' : '' }, tile(x.icon, x.color, 't-sm'),
        h('div', h('b', doneTD(x.takedown) ? t('send.shutDown', { what: x.title }) : x.title), h('p.mono.sel', x.value)), hookButtons(a, x, true), copyButton(app.bridge, () => x.value, t('ui.copy'), 'sm ghost')))) : null,
      rows.length > 4 ? h('p.fine', t('send.moreAtEnd', { n: rows.length - 4 })) : null);
  }

  /* ---- what left the PC ---- */
  function flow(a, r) {
    const state = r.dataLeft; let sends = r.sends.slice().sort((x, y) => (y.after - x.after) || (y.bytes - x.bytes));
    if (!state && !sends.length) return null;
    const more = Math.max(0, sends.length - 3); sends = sends.slice(0, 3);
    const says = state === 'nothing' ? h('div.fl-say.good', line('check'), h('div', h('b', t('gist.nothingLeft')), sends.length ? h('p', t('flow.earlier')) : null))
      : state === 'cannot-tell' ? h('div.fl-say.warn', line('ask'), h('div', h('b', t('gist.cannotTell')), r.dataLeftWhy.map(w => h('p', goN(w)))))
        : null;
    const legend = h('div.legend', sends.some(x => x.after) ? h('span', h('i.lg.r'), t('flow.gotOut')) : null, sends.some(x => !x.after) ? h('span', h('i.lg.a'), t('flow.before')) : null);
    let diagram = null;
    if (sends.length) {
      const p = a.program; const [ic, c] = alertIcon(a.category === 'miner' ? 'miner' : a.category === 'clipper' ? 'clipper' : 'stealer');
      const src = h('div.fl-src', tile(ic, c, 't-lg'), h('div', h('b', p ? p.name : t('flow.theProgram')), h('p', p ? (p.signed ? t('flow.signed') : t('flow.unsigned')) : '')));
      const dst = h('div.fl-dst', sends.map(x => h('div.fl-card', { class: x.after ? 'red' : 'amber' },
        h('span.fl-h', x.host || x.to), h('b', t(x.after ? 'flow.amountOut' : 'flow.amountWent', { amount: bytes(x.bytes) })),
        h('span.fl-s', x.after ? t(x.offsetMs <= 0 ? 'flow.beforeBait' : 'flow.afterBait', { span: span(Math.abs(x.offsetMs)), lan: x.lan ? 'yes' : 'no' }) : t('flow.beforeAnything', { lan: x.lan ? 'yes' : 'no' })))));
      const svg = s('svg', { class: 'fl-svg', 'aria-hidden': 'true' });
      diagram = h('div.flow', { vars: { '--n': sends.length } }, src, svg, dst);
      flowBox = diagram; flowData = sends;
    } else { flowBox = null; flowData = null; }
    // "3 sends blocked / 194 KB never left" isn't known yet (absent: blockedSends)
    return panel('r-flow', t('flow.title'), sends.length ? legend : null, says, diagram, more ? h('p.fine', t('flow.moreDest', { n: more })) : null);
  }
  // The ribbons are measured once the panel has a size.
  function drawFlow() {
    flows = [];
    if (!flowBox || !flowBox.isConnected) return;
    const svg = flowBox.querySelector('.fl-svg'), W = svg.clientWidth, H = svg.clientHeight; if (!W || !H) return;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.replaceChildren();
    const n = flowData.length, cardH = 78, gap = 14, total = n * cardH + (n - 1) * gap, top = (H - total) / 2, g = s('g', {});
    flowData.forEach((x, i) => {
      const y1 = top + i * (cardH + gap) + cardH / 2, y0 = H / 2 + (i - (n - 1) / 2) * 26;
      const d = `M0 ${y0.toFixed(1)} C${(W * .45).toFixed(1)} ${y0.toFixed(1)} ${(W * .5).toFixed(1)} ${y1.toFixed(1)} ${W} ${y1.toFixed(1)}`;
      const wd = x.after ? clamp(Math.log10(Math.max(10, x.bytes)) * 4.4, 6, 24) : 5;
      const path = s('path', { d, class: x.after ? 'fl-p red' : 'fl-p amber', 'stroke-width': wd.toFixed(1) }); svg.append(path);
      const L = path.getTotalLength(), dots = x.after ? 6 : 3;
      for (let k = 0; k < dots; k++) { const c = s('circle', { r: x.after ? 3.2 : 2.2, class: x.after ? 'fl-d red' : 'fl-d amber' }); g.append(c); const o = { path, L, c, off: k / dots, sp: x.after ? .16 : .1, w: wd, j: ((k * 7 + i * 3) % 5) / 5 - .4 }; flows.push(o); place(o, o.off); }
    });
    svg.append(g);
  }
  function place(f, k) { const p = f.path.getPointAtLength(k * f.L); f.c.setAttribute('cx', p.x.toFixed(1)); f.c.setAttribute('cy', (p.y + f.j * f.w * .7).toFixed(1)); f.c.setAttribute('opacity', (Math.sin(k * Math.PI) * .9 + .1).toFixed(2)); }
  if (!reduced) app.onFrame(t0 => { if (flows.length && el.classList.contains('on')) for (const f of flows) place(f, (t0 * f.sp + f.off) % 1); });
  new ResizeObserver(() => drawFlow()).observe(el);

  /* ---- the files it packed ---- */
  function files(r) {
    if (!r.staged.length && !r.unpacked.length) return null;
    const TAG = { 'real-copy': ['files.real', 'red'], bait: ['files.bait', 'ice'], 'named-like': ['files.namedLike', 'amber'] };
    const blocks = r.staged.slice(0, 3).map(f => {
      const big = Math.max(1, ...f.entries.map(e => e.size));
      const about = [f.folder ? t('files.sizeIn', { size: bytes(f.size), folder: baseName(f.folder) || f.folder }) : bytes(f.size), f.heldOpen ? t('files.heldOpen') : ''].filter(Boolean).join(t('files.sep'));
      return h('div.stg', h('div.zip', h('div.zipico', tile(f.archive ? 'zip' : 'doc', COLORS.amber)), h('div', h('b.sel', f.name || baseName(f.path)), h('p', about))),
        f.what && !f.entries.length ? h('p.fine', goN(cap(f.what) + '.')) : null,
        f.entries.length ? h('div.bars', f.entries.slice(0, 6).map(e => { const [word, tone] = TAG[e.tag] || ['', 'dim']; return h('div', { class: tone, vars: { '--w': Math.max(2, Math.round(e.size / big * 100)) + '%' } }, h('span', line(e.tag === 'bait' ? 'hook' : e.tag === 'real-copy' ? 'warn' : 'doc'), h('span.bn', e.name)), h('em', bytes(e.size)), word ? h('small', t(word)) : h('small.none'), h('u')); })) : null,
        f.entries.length > 6 || f.more ? h('p.fine', t('files.notShown', { n: (f.entries.length > 6 ? f.entries.length - 6 : 0) + (f.more || 0) })) : null);
    });
    const saved = r.staged.some(f => f.saved);
    return panel('r-files', r.staged.length ? t('files.packed') : t('files.left'), saved ? t('files.kept') : '', blocks,
      r.staged.length > 3 ? h('p.fine', t('files.moreAtEnd', { n: r.staged.length - 3 })) : null,
      r.unpacked.length ? h('div.unp', h('b', t('files.unpacked')), list(r.unpacked.slice(0, 4).map(u => t('files.unpackedRow', { dir: baseName(u.dir) || u.dir, n: u.files, size: bytes(u.size) })))) : null);
  }

  /* ---- the program ---- */
  function program(a) {
    const p = a.program; if (!p) return null;
    const row = (k, v, cls = '') => v ? h('div', h('dt', k), h('dd', { class: cls + ' sel' }, v)) : null;
    const sha = p.sha256 ? p.sha256.replace(/(.{4})/g, '$1 ').trim() : '';
    const copyAll = a.report && a.report.sections && a.report.sections.length
      ? copyButton(app.bridge, () => a.report.sections.map(x => x.title.toUpperCase() + '\n' + x.lines.join('\n')).join('\n\n'), t('prog.copyAll')) : null;
    // The program's size isn't known yet (absent: programSize)
    return panel('r-prog', t('prog.title'), copyAll, h('dl',
      row(t('prog.file'), p.path), row(t('prog.signature'), p.signed && p.signer && p.signature === `Signed by ${p.signer}.` ? signedBy(p.signer) : goN(p.signature), p.signed ? '' : 'redt'),
      payload(p.payload),
      row(t('prog.startedBy'), p.startSteps && p.startSteps.length ? chain(p.startSteps) : p.startedBy),
      security(p),
      modules(p), p.commandLine && p.commandLine.replace(/"/g, '') !== p.path ? row(t('prog.cmd'), p.commandLine, 'mono') : null,
      row(t('prog.ranAs'), p.user), p.origin && p.origin.line ? h('div', h('dt', t('prog.cameFrom')), h('dd.sel', originWords(p.origin), h('small', t('prog.lead')))) : null,
      row(t('prog.process'), p.exited ? t('prog.ended', { pid: String(p.pid) }) : String(p.pid)),
      sha ? h('div', h('dt', t('prog.fingerprint')), h('dd.mono.sel', sha, copyButton(app.bridge, () => p.sha256, t('ui.copy'), 'sm ghost'))) : null,
      a.baits.length ? row(t('prog.baits', { n: a.baits.length }), a.baits.map(b => goT(b.label)).join(', ')) : null));
  }

  // Where the browser said a file came from ("Downloaded from …").
  const originWords = o => language() !== 'en' && o.line.startsWith('Downloaded from ') ? t('prog.downloadedFrom', { url: o.line.slice(16) }) : goN(o.line);
  // What started it, oldest first: "explorer.exe → ecmds.exe (pid 4410) → rundll32.exe".
  const chain = steps => steps.map(st => st.ended ? t('prog.chainEnded', { pid: String(st.pid) }) : st.pid ? t('prog.chainPid', { name: st.name, pid: String(st.pid) }) : st.name).join(' → ');
  // Go's words as a sentence: capitalised, with a full stop (English ones
  // stay marked as English).
  const dot = x => /[.!?…]$/.test(x) ? x : x + '.';
  const sentence = n => { if (typeof n === 'string') return dot(cap(n)); n.textContent = dot(cap(n.textContent)); return n; };
  // A file's signature as a sentence: "Signed by Contoso Ltd.", "Not signed."
  const sigSentence = f => f.signed ? (f.signer ? signedBy(f.signer) : t('caught.signed')) : f.signature ? sentence(goN(f.signature)) : '';

  // What a Windows host program (rundll32, regsvr32, mshta, a script host,
  // PowerShell) was told to run: that, not Windows' own file, is the payload.
  function payload(pl) {
    if (!pl) return null;
    const what = pl.kind === 'code' ? pl.code : pl.path;
    const sub = [pl.entry ? t('pl.function', { name: pl.entry }) : '', pl.note ? sentence(goN(pl.note)) : sigSentence(pl),
      pl.linkedBefore ? t('pl.linkedBefore', { dir: pl.linkedBefore }) : ''].filter(Boolean);
    const sha = pl.sha256 ? pl.sha256.replace(/(.{4})/g, '$1 ').trim() : '';
    let copy = null;
    if (sha) { copy = copyButton(app.bridge, () => pl.sha256, t('ui.copy'), 'sm ghost'); copy.setAttribute('aria-label', t('pl.copySha')); }
    return [
      h('div.r-payload', h('dt', t('pl.label', { kind: pl.kind, clsid: pl.clsid || '' })), h('dd', { class: 'sel' + (pl.kind === 'code' ? ' mono' : '') }, what || '',
        sub.length ? h('small', { class: pl.signed || pl.note ? '' : 'redt' }, sub.flatMap((x, i) => i ? [' ', x] : [x])) : null)),
      sha ? h('div', h('dt', t('pl.fingerprint')), h('dd.mono.sel', sha, copy)) : null,
      pl.origin && pl.origin.line ? h('div', h('dt', t('pl.cameFrom')), h('dd.sel', originWords(pl.origin), h('small', t('prog.lead')))) : null];
  }
  // When a security company vouches for it, what it ran or what started it:
  // said plainly, for the person to judge.
  const SEC = { program: 'sec.program', payload: 'sec.payload', parent: 'sec.parent' };
  function security(p) {
    const notes = (p.securityNotes || []).filter(n => SEC[n.of]);
    let words = null;
    if (notes.length) words = [...notes.map(n => t(SEC[n.of], { signer: n.signer, vendor: n.vendor, name: n.name || '', noun: n.noun || '' })), t('sec.judge')].join(' ');
    else if (p.security && p.security.length) words = goN(p.security.join(' '));
    return words ? h('div.r-secv', h('dt', t('prog.worthKnowing')), h('dd.sel', words)) : null;
  }
  // The add-ons (DLLs) it had loaded that aren't Windows' own.
  function modules(p) {
    if ((!p.modules || !p.modules.length) && !p.modulesIncomplete) return null;
    return h('div.r-mods', h('dt', t('prog.modules')), h('dd',
      h('ul', (p.modules || []).map(m => h('li', h('span.mono.sel', m.path), ' ',
        h('small', { class: m.signed || m.skip ? '' : 'redt' }, m.skip ? tx('mod.skipped', { why: goN(m.skip) }) : sigSentence(m))))),
      p.modulesMore ? h('small', t('prog.modulesMore', { n: p.modulesMore })) : null,
      p.modulesIncomplete ? h('small.redt', t('prog.modulesIncomplete')) : null));
  }

  /* ---- evidence, what ABA did, what it could see ---- */
  function evidence(a, r) {
    const ev = r && r.evidence; const kids = [];
    if (ev) {
      kids.push(h('div.ev-top', tile(ev.saved ? 'lock' : 'doc', ev.saved ? COLORS.green : COLORS.dim, 't-lg'), h('div', h('b', ev.saved ? t('ev.saved') : t('ev.notSaved')), ev.saved && ev.folder ? h('p.mono.sel', ev.folder) : null)));
      const notes = [];
      if (ev.memoryImage) notes.push(t('ev.memory'));
      if (ev.memoryScanned) notes.push(t('ev.scanned', { size: bytes(ev.memoryScanned) }));
      if (notes.length) kids.push(list(notes));
    }
    if (a.did.length) kids.push(h('h4', t('ev.did')), h('ul.r-did', a.did.map(d => h('li', { class: d.ok ? 'ok' : 'bad' }, line(d.ok ? 'check' : 'warn'), h('span', goN(d.words)), h('time', clock(d.time))))));
    if (a.reasons.length) kids.push(h('h4', t('ev.why')), list(a.reasons.map(cap)));
    return kids.length ? panel('r-evid', t('ev.title'), null, kids) : null;
  }
  function seen(r) {
    const kids = [];
    if (r.watched.length) kids.push(h('div.r-watch', r.watched.map(w => h('div', { class: w.state }, line(w.state === 'watched' ? 'check' : w.state === 'absent' ? 'min' : 'ask'),
      h('span', h('b', goN(cap(w.name))), h('small', w.state === 'watched' ? t('seen.watched') : w.state === 'absent' ? t('seen.absent') : w.why ? [t('seen.notSeenWhy'), ' ', goN(w.why)] : t('seen.notSeen')))))));
    if (r.notes.length) kids.push(h('h4', t('seen.couldnt')), list(r.notes));
    if (r.left.length) kids.push(h('h4', t('seen.again')), list(r.left, 'bad'));
    if (r.openFiles.length) kids.push(h('h4', t('seen.open')), list(r.openFiles.slice(0, 5).map(f => baseName(f.path) + (f.what ? ` (${goT(f.what)})` : '')), 'mono'));
    return kids.length ? panel('r-seen', t('seen.title'), null, kids) : null;
  }
  function unsure(r) {
    if (!r.unsure.length && !r.leads.length) return null;
    return h('div.panel.r-unsure', { data: { reveal: '1' } }, line('ask'), h('div',
      r.unsure.length ? [h('h3', t('unsure.title')), list(r.unsure)] : null,
      r.leads.length ? [h('h3', t('unsure.hints')), list(r.leads)] : null));
  }
  function fullText(r) {
    if (!r.sections.length) return null;
    const body = h('div.r-text', { hidden: true, lang: 'en' }, r.sections.map(x => h('section', h('h4', x.title), x.lines.map(l => h('p.mono.sel', l)))));
    const tog = h('button.btn.sm', { type: 'button', 'aria-expanded': 'false', on: { click: () => { body.hidden = !body.hidden; tog.setAttribute('aria-expanded', String(!body.hidden)); tog.querySelector('span').textContent = body.hidden ? t('full.show') : t('full.hide'); } } }, h('span', t('full.show')));
    return panel('r-full', t('full.title'), tog, language() === 'en' ? null : h('p.fine', t('full.english')), body);
  }

  /* ---- undo the damage (ransomware undo: docs/ransomware-undo.md) ---- */
  // The plan (the dry run) and what a restore did, per alert, kept while
  // the report is redrawn. Every path is shown as text; what ABA's service
  // wrote (a reason, a note, a step) is English, marked as such.
  const U = { id: '', busy: '', plan: null, out: null, err: null, step: '' };
  const SHOW = 40;
  // (a list that scrolls takes the focus, so the keyboard can scroll it)
  const pathList = (items, label, cls = '') => h('ul.r-list.ud-files', { class: cls, tabindex: '0', 'aria-label': label }, items.slice(0, SHOW).map(it => h('li', h('span.mono.sel', it.path), it.why ? h('small', ' ', goN(it.why)) : null)));
  const more = (n, shown) => n > shown ? h('p.fine', ...tx('ud.more', { n: n - shown, cmd: h('span.mono', 'aba undo preview') })) : null;
  async function undoPreview(a) {
    U.busy = 'preview'; U.err = null; U.out = null; update(A, true);
    const r = await app.bridge.act('undo-preview', a.id);
    U.busy = ''; U.plan = r.ok && r.details && Array.isArray(r.details.restore) ? r.details : null;
    if (!U.plan) U.err = words({ ok: false, message: r.message }, '', t('ud.cantCompare'));
    update(A, true);
  }
  async function undoRestore(a, unsure) {
    const p = U.plan; const n = p.counts.restore + (unsure ? p.counts.unsure : 0);
    const ok = await confirmDialog(t('ud.confirmT', { n }), [t('ud.confirm1', { when: dayTime(p.copies[0].created) }), t('ud.confirm2')],
      { yes: t('ud.restoreThem'), icon: 'history', color: COLORS.ice });
    if (!ok) return;
    U.busy = 'restore'; U.step = ''; update(A, true);
    const stop = app.watchProgress(evs => { const st = evs.filter(e => e.event === 'step'); U.step = st.length ? st[st.length - 1].text : ''; update(A, true); });
    // (the preview's digest: ABA restores only if a fresh look finds the same)
    const r = await app.bridge.act('undo-restore', a.id, p.digest + (unsure ? ',unsure' : ''));
    stop(); U.busy = '';
    U.out = r.details && Array.isArray(r.details.restored) ? r.details : null;
    toast(U.out ? (U.out.failed.length ? t('ud.someFailed', { n: U.out.restored.length, f: U.out.failed.length }) : t('ud.restoredN', { n: U.out.restored.length }))
      : words({ ok: false, message: r.message }, '', t('ud.didntFinish')), r.ok ? 'ok' : 'bad');
    U.plan = null; await app.refreshAlert(a.id); update(A, true);
  }
  function undoPanel(a) {
    const u = a.undo; if (!u || !u.supported) return null;
    if (U.id !== a.id) Object.assign(U, { id: a.id, busy: '', plan: null, out: null, err: null });
    const kids = [];
    kids.push(h('div.ud-top', tile('history', COLORS.ice, 't-lg', { live: true }), h('div', h('p', t(u.ransomware ? 'ud.introRansom' : 'ud.introReader')),
      !u.on ? h('p.fine', t('ud.offNote')) : null,
      u.restored ? h('p.ud-done', line('check'), t('ud.restoredAt', { when: dayTime(u.restored) })) : null)));
    if (U.busy === 'preview') kids.push(h('div.s-prog', spinner(), h('span', t('ud.comparing'))));
    else if (U.busy === 'restore') kids.push(h('div.s-prog', spinner(), h('span', U.step ? goN(U.step) : t('ud.restoring'))));
    else if (U.out) {
      const o = U.out;
      kids.push(h('p.ud-sum', line(o.failed.length ? 'warn' : 'check'), t('ud.restoredN', { n: o.restored.length }), o.failed.length ? [' ', t('ud.failedN', { n: o.failed.length })] : null));
      if (o.failed.length) kids.push(h('ul.r-list.ud-files.bad', { tabindex: '0', 'aria-label': t('ud.lFailed') }, o.failed.slice(0, SHOW).map(d => h('li', h('span.mono.sel', d.path), h('small', ' ', goN(d.error))))), more(o.failed.length, SHOW));
      const moved = o.restored.filter(d => d.as);
      if (moved.length) kids.push(h('h4', t('ud.putBackNext')), h('ul.r-list.ud-files', { tabindex: '0', 'aria-label': t('ud.putBackNext') }, moved.slice(0, SHOW).map(d => h('li', h('span.mono.sel', d.as)))));
      if (o.record) kids.push(h('p.fine', ...tx('ud.record', { path: h('span.mono.sel', o.record) })));
    } else if (U.plan) {
      const p = U.plan, c = p.counts;
      for (const n of p.notes) kids.push(h('p.ud-note', line('warn'), goN(n)));
      const when = p.copies.length ? dayTime(p.copies[0].created) : '';
      const un = c.unsure ? tick(false, t('ud.alsoRestore')) : null;
      if (!c.restore && !c.unsure) kids.push(h('p.ud-sum', line('check'), when ? t('ud.nothingFrom', { when }) : t('ud.nothing')));
      else kids.push(h('p.ud-sum', when ? t('ud.toRestoreFrom', { n: c.restore, size: bytes(c.bytes), when }) : t('ud.toRestore', { n: c.restore, size: bytes(c.bytes) })),
        // (the button first: the lists can be long)
        h('div.ud-btns', button(t('ud.restoreThese'), { icon: 'history', cls: 'primary sm', onClick: () => undoRestore(a, un && un.getAttribute('aria-checked') === 'true') }),
          button(t('ud.lookAgain'), { icon: 'refresh', cls: 'sm ghost', onClick: () => undoPreview(a) }),
          h('span.fine', t('ud.keptRenamed'))));
      if (c.restore) kids.push(pathList(p.restore, t('ud.lRestore')), more(c.restore, Math.min(SHOW, p.restore.length)));
      if (c.unsure) kids.push(h('h4', t('ud.unsureH', { n: c.unsure })), pathList(p.unsure, t('ud.lUnsure')), more(c.unsure, Math.min(SHOW, p.unsure.length)), h('label.ud-un', un, h('span', t('ud.alsoRestoreN', { n: c.unsure }))));
      if (c.new) kids.push(h('h4', t('ud.newH', { n: c.new })), pathList(p.new, t('ud.lNew')), more(c.new, Math.min(SHOW, p.new.length)));
      if (c.kept) kids.push(h('p.fine', t('ud.keptOther', { n: c.kept })));
    } else {
      if (U.err) kids.push(h('p.ud-note', line('warn'), h('span', U.err)));
      kids.push(h('div.ud-btns', button(t(u.ransomware ? 'ud.seeRestorable' : 'ud.seeChanged'), { icon: 'history', cls: 'sm' + (u.ransomware ? ' primary' : ''), onClick: () => undoPreview(a) })),
        h('p.fine', t('ud.nothingChanges')));
    }
    return panel('r-undo', t(u.ransomware ? 'ud.titleRansom' : 'ud.titleReader'), null, kids);
  }

  /* ---- share it, copy it raw, look again ---- */
  function tools(a) {
    const exp = button(t('tools.save'), { icon: 'save', cls: 'sm', onClick: () => exportIoc(a) });
    const raw = button(t('tools.raw'), { icon: 'code', cls: 'sm ghost', title: t('tools.rawTitle'), onClick: async () => {
      const r = await app.bridge.act('alert-json', a.id);
      const ok = r.ok && r.details && await app.bridge.copy(JSON.stringify(r.details, null, 2));
      toast(ok ? t('tools.rawCopied') : words(r, '', t('tools.rawFailed')), ok ? 'ok' : 'bad');
    } });
    const again = a.frozenNow && a.program ? button(t('tools.again'), { icon: 'refresh', cls: 'sm ghost', title: t('tools.againTitle'), onClick: async () => {
      toast(t('tools.againBusy'), 'info');
      const r = await app.bridge.act('autopsy-now', a.id);
      toast(words(r, t('tools.againDone'), t('tools.againFailed')), r.ok ? 'ok' : 'bad');
      await app.refreshAlert(a.id);
    } }) : null;
    return h('div.r-tools', exp, raw, again);
  }
  async function exportIoc(a) {
    const r = await app.bridge.act('export-ioc', a.id);
    if (!r.ok) { toast(words(r, '', t('ioc.cantSave')), 'bad'); return; }
    const d = r.details || {}; const path = typeof d.path === 'string' ? d.path : ''; const text = d.ioc ? JSON.stringify(d.ioc, null, 2) : '';
    dialog(t('ioc.title'), [
      h('p.dlg-note', t('ioc.note')),
      h('div.ex-where', tile('save', COLORS.green, 't-lg'), h('div', h('b', t('ioc.where')), h('p.mono.sel', path)), copyButton(app.bridge, () => path, t('ioc.copyPath'))),
      text ? h('div.bf', h('div.bf-h', h('b', t('ioc.inIt')), copyButton(app.bridge, () => text, t('ui.copyIt'), 'sm ghost')), h('pre.well.sel', { tabindex: '0' }, text)) : null,
    ], { wide: true });
  }

  function update(a, force) {
    if (!a) return;
    const key = JSON.stringify(a); if (key === last && !force) return; last = key;
    const fresh = !A || A.id !== a.id; A = a; const keep = el.scrollTop;
    const r = a.report, p = a.program, ready = r && !r.pending;
    const title = p ? t('report.title', { name: p.name }) : goT(a.title);
    const n = ready ? r.steps.length : 0;
    const head = h('div.r-head', { data: { tone: r ? (r.pending ? 'wait' : r.tone) : 'info' } },
      h('button.back.lnk', { type: 'button', on: { click: () => app.go('caught', { id: a.id }) } }, line('back'), t(a.notice ? 'report.backNotice' : 'report.back')),
      h('h1', { class: title.length > 30 ? 'long' : '' }, title),
      h('p', r && r.pending ? [spinner(), t('report.pending')]
        : ready ? [language() === 'en' ? h('span', r.headline) : h('span', h('b', gist(r)), ' ', goN(r.headline)), n ? h('span', t(r.stepsUrgent ? 'report.stepsNow' : 'report.stepsSafe', { n })) : null]
          : [h('span', p ? didWhat(a, h('b', p.name)) : goN(a.summary)), h('span', t('report.noLook'))]));
    head.append(tools(a));
    const two = (cls, ...kids) => { kids = kids.filter(Boolean); return kids.length ? h('div.r-two', { class: cls + (kids.length === 1 ? ' one' : '') }, kids) : null; };
    flowBox = null; flowData = null;
    fill(wrap, head,
      a.undo && a.undo.ransomware ? undoPanel(a) : null,
      ready ? unsure(r) : null,
      ready ? timeline(a, r) : null,
      two('', todo(a, ready ? r : null), sending(a, ready ? r : null)),
      ready ? flow(a, r) : null,
      two('b', ready ? files(r) : null, program(a)),
      two('c', evidence(a, ready ? r : null), ready ? seen(r) : null),
      a.undo && !a.undo.ransomware ? undoPanel(a) : null,
      ready && r.steps.length && a.checklist.length ? panel('r-after', t('report.after'), null, h('ol.r-check', a.checklist.map(w => h('li', goN(w))))) : null,
      ready ? fullText(r) : null);
    for (const pn of wrap.querySelectorAll('[data-reveal]')) { if (fresh && !reduced) io.observe(pn); else pn.classList.add('in'); }
    if (!fresh) el.scrollTop = keep;
    requestAnimationFrame(drawFlow);
  }
  return {
    el, update, get alert() { return A; },
    enterScreen() { el.scrollTop = 0; app.setScroll(0); requestAnimationFrame(drawFlow); },
    revealAll() { for (const pn of wrap.querySelectorAll('[data-reveal]')) pn.classList.add('in'); },
    reset() { last = ''; A = null; },
  };
}
