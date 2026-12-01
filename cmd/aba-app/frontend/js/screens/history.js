// History: twelve weeks as an ice tray (a cube for every catch), and every
// alert in a list.
import { h, $, fill, day, date, now, monthName } from '../dom.js';
import { t, goT, monthDay, weekdayShort } from '../i18n.js';
import { rowLine } from '../words.js';
import { tile, line, alertIcon } from '../icons.js';
import { enter } from '../ui.js';

const OUT = { frozen: 'ice', 'cut-off': 'ice', killed: 'ink', trusted: 'green', resumed: 'ink', stopped: 'ink', alerted: 'amber', answered: 'ink' };
const key = d => `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
const isQuiet = it => it.outcome === 'noted';
// (a notice caught nothing: ABA telling you something about itself, an amber dot)
const isCatch = it => !it.test && !it.notice && it.outcome !== 'noted' && it.outcome !== 'trusted';

export function createHistory(app) {
  const el = $('#history');
  const cal = h('div#cal'), stats = h('div.hi-stats'), rows = h('div.hi-list.panel', { role: 'list' });
  const sub = h('p');
  el.append(enter(h('div.hd', h('h1', t('nav.history')), sub), 'left', .1),
    enter(h('div.panel.hi-cal', cal, h('div.legend.cal-leg', h('span', h('i.cube.s'), t('hist.legCaught')), h('span', h('i.cdot.t'), t('hist.legTrusted')), h('span', h('i.cdot.n'), t('hist.legNotice')), h('span', h('i.cdot.q'), t('hist.legQuiet')))), 'up', .25),
    h('div.hi-right', enter(stats, 'right', .35), enter(rows, 'right', .47)));

  let last = '', selected = '', openQuiet = false, H = null;
  function update(hist) {
    if (!hist) return;
    const k = JSON.stringify(hist) + key(now()); if (k === last) return; last = k; H = hist;
    draw();
  }
  function select(id) { selected = id; draw(); const r = rows.querySelector('.row.sel'); if (r) r.scrollIntoView({ block: 'nearest' }); }

  function draw() {
    const hist = H, items = hist.items;
    sub.textContent = items.length ? t('hist.sub') : t('hist.subEmpty');
    if (!selected) { const f = items.find(i => i.outcome === 'frozen' || i.outcome === 'cut-off'); selected = f ? f.id : ''; }

    // ---- the ice tray: 12 weeks, Monday first, ending this week
    const today = now(); today.setHours(0, 0, 0, 0);
    const start = new Date(today); start.setDate(start.getDate() - ((start.getDay() + 6) % 7) - 77);
    const byDay = new Map(); for (const it of items) { const d = date(it.time); if (!d) continue; const kk = key(d); if (!byDay.has(kk)) byDay.set(kk, []); byDay.get(kk).push(it); }
    const cells = [h('span')]; let lastM = -1;
    for (let c = 0; c < 12; c++) { const d0 = new Date(start); d0.setDate(d0.getDate() + c * 7); const m = d0.getDate() <= 7 || c === 0 ? d0.getMonth() : -1; cells.push(h('span.cm', m >= 0 && m !== lastM ? monthName(m) : '')); if (m >= 0) lastM = m; }
    const wd = [0, 2, 4, 6].reduce((o, r) => { const d = new Date(start); d.setDate(d.getDate() + r); o[r] = weekdayShort(d); return o; }, ['', '', '', '', '', '', '']); let n = 0;
    for (let r = 0; r < 7; r++) {
      cells.push(h('span.cw', wd[r]));
      for (let c = 0; c < 12; c++) {
        const d = new Date(start); d.setDate(d.getDate() + c * 7 + r); const its = byDay.get(key(d)) || [];
        const catchIt = its.find(isCatch), testIt = its.find(i => i.test), trustIt = its.find(i => i.outcome === 'trusted'), quiet = its.filter(isQuiet).length;
        const noteIt = its.find(i => i.notice);
        const top = catchIt || testIt || trustIt || noteIt || its[0];
        let cls = 'cell', inner = null;
        if (d > today) cls += ' fut';
        else if (catchIt || testIt) { cls += ' f' + (catchIt ? '' : ' test'); const g = top.icon === 'miner' ? 'pick' : top.icon === 'clipper' ? 'clipboard' : top.icon === 'system' ? 'warn' : 'snow'; inner = h('i', { vars: { '--k': n++ } }, ...line(g).childNodes); }
        else if (trustIt) cls += ' t';
        else if (noteIt) cls += ' n';
        else if (quiet) cls += ' q' + (quiet > 1 ? ' q2' : '');
        if (top && its.some(i => i.id === selected)) cls += ' sel';
        const label = monthDay(d);
        cells.push(top && d <= today
          ? h('button', { type: 'button', class: cls, vars: { '--col': c }, 'aria-label': t('hist.cell', { day: label, n: its.length }), title: label, on: { click: () => { if (isQuiet(top)) openQuiet = true; select(top.id); } } }, inner)
          : h('div', { class: cls, vars: { '--col': c } }));
      }
    }
    fill(cal, cells);

    // ---- the numbers
    const cn = hist.counts;
    fill(stats, h('div.panel.st.ice', h('b', String(cn.caught)), h('span', t('hist.caught', { n: cn.caught })), h('i.cube.big', { 'aria-hidden': 'true' })), h('div.panel.st', h('b', String(cn.trusted)), h('span', t('hist.trusted', { n: cn.trusted }))), h('div.panel.st', h('b', String(cn.quiet)), h('span', t('hist.quiet', { n: cn.quiet }))));

    // ---- the list: catches one by one, harmless touches together
    const main = items.filter(i => !isQuiet(i)), quiet = items.filter(isQuiet);
    const row = (it, i) => {
      const [ic, c] = alertIcon(it.icon); const o = OUT[it.outcome];
      return h('button.row', { type: 'button', role: 'listitem', class: it.id === selected ? 'sel' : '', vars: { '--k': Math.min(i, 10) }, data: { id: it.id }, on: { click: () => app.openAlert(it.id) } },
        tile(ic, c), h('div', h('b', it.program || goT(it.title)), h('p', rowLine(it))),
        h('span.rt2', h('time', day(it.time)), it.test ? h('span.res', { data: { c: 'ice' } }, t('hist.test')) : o ? h('span.res', { data: { c: o } }, t(it.outcome === 'resumed' ? 'hist.letGo' : 'outcome.' + it.outcome)) : null));
    };
    const list = main.map(row);
    if (quiet.length) {
      const names = [...new Set(quiet.map(q => q.program).filter(Boolean))].slice(0, 2).join(', ');
      list.push(h('button.row.grp', { type: 'button', role: 'listitem', 'aria-expanded': String(openQuiet), vars: { '--k': Math.min(main.length, 10) }, on: { click: () => { openQuiet = !openQuiet; draw(); } } },
        tile('eye', '#57c487'), h('div', h('b', t('hist.harmless', { n: quiet.length })), h('p', names ? t('hist.signedLike', { names }) : t('hist.nothingToDo'))), line(openQuiet ? 'down' : 'chev')));
      if (openQuiet) list.push(...quiet.map((q, i) => { const r = row(q, main.length + 1 + i); r.classList.add('sub'); return r; }));
    }
    if (!list.length) list.push(h('p.empty', t('hist.none')));
    fill(rows, list);
  }

  return { el, update, select };
}
