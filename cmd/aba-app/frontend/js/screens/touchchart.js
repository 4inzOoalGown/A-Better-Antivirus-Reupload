// Home's "Bait touches, last 30 days": a glowing line of every day's touches
// (Snapshot.touches: counts only), the catches marked as ice diamonds that
// open their report, and a tooltip for the day under the pointer (or the
// marker in focus). Days before ABA was installed are left out.
import { h, s, fill, clamp } from '../dom.js';
import { t, goT, monthDay } from '../i18n.js';
import { catchLabel } from '../words.js';
import { line } from '../icons.js';
import { reduced } from '../gfx.js';

const W0 = 1000, H0 = 150, TOP = 26, BOT = 8; // the drawing's own units (it's stretched to the panel)

// "Nov 19" from "2026-11-19" (a day, not a moment: no time zone).
export function dayWords(d, today) {
  if (d === today) return t('day.today');
  const [y, m, dd] = d.split('-').map(Number);
  return monthDay(new Date(y, m - 1, dd), String(y) !== today.slice(0, 4));
}

export function createTouchChart(app) {
  const plot = h('div.tch-plot', { role: 'group' }); // (a group: its catches are buttons)
  const svg = s('svg', { class: 'tch-svg', viewBox: `0 0 ${W0} ${H0}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' });
  const before = h('div.tch-bef', { 'aria-hidden': 'true' });
  const marks = h('div.tch-marks'), axis = h('div.tch-axis', { 'aria-hidden': 'true' });
  const tip = h('div.tch-tip', { role: 'status', hidden: true }), hair = h('i.tch-hair', { hidden: true });
  plot.append(svg, before, hair, marks, tip);
  const legend = h('div.legend.tch-legend', h('span', h('i.lg.g'), t('chart.harmless')), h('span', h('i.lg.d'), t('hist.legCaught')));
  const note = h('p.tch-note');
  const el = h('div.tch', plot, axis, note);
  let T = null, drawn = false;

  const xOf = (i, n) => n <= 1 ? W0 / 2 : 12 + (W0 - 24) * i / (n - 1);
  function show(i, text) {
    const n = T.days.length, x = xOf(i, n) / W0 * 100;
    fill(tip, ...text);
    tip.hidden = false; hair.hidden = false;
    tip.style.setProperty('--x', clamp(x, 8, 92) + '%'); hair.style.setProperty('--x', x + '%');
  }
  function hide() { tip.hidden = true; hair.hidden = true; }
  function dayTip(i) {
    const d = T.days[i], today = T.days[T.days.length - 1].date, n = d.quiet + d.alerts;
    if (T.from && d.date < T.from) return [h('b', dayWords(d.date, today)), h('span', t('chart.beforeInstall'))];
    const c = T.catches.filter(x => x.date === d.date);
    return [h('b', dayWords(d.date, today)), c.length ? c.map(x => h('span.tch-c', catchLabel(x.label))) : null,
      h('span', n === 0 ? t('chart.nothing') : t(d.quiet === n ? 'chart.allHarmless' : d.quiet ? 'chart.someHarmless' : 'chart.touches', { n, q: d.quiet }))];
  }
  plot.addEventListener('pointermove', e => {
    if (!T) return;
    const r = plot.getBoundingClientRect(); if (!r.width) return;
    const n = T.days.length, k = clamp((e.clientX - r.left) / r.width);
    const i = clamp(Math.round((k * W0 - 12) / (W0 - 24) * (n - 1)), 0, n - 1);
    show(i, dayTip(i));
  });
  plot.addEventListener('pointerleave', () => { if (!plot.contains(document.activeElement)) hide(); });

  function update(tc) {
    const key = JSON.stringify(tc); if (T && key === JSON.stringify(T)) return; T = tc;
    const n = T.days.length, today = T.days[n - 1].date;
    const first = T.days.findIndex(d => !T.from || d.date >= T.from);
    const vals = T.days.map(d => d.quiet + d.alerts), max = Math.max(4, ...vals);
    const y = v => H0 - BOT - (H0 - TOP - BOT) * v / max;
    const pts = vals.map((v, i) => [xOf(i, n), y(v)]).slice(Math.max(0, first));
    // a smooth curve through the points (monotone: it never overshoots below zero)
    let d = '';
    pts.forEach(([x, yy], i) => {
      if (!i) { d = `M${x.toFixed(1)} ${yy.toFixed(1)}`; return; }
      const [px, py] = pts[i - 1], mx = (px + x) / 2;
      d += ` C${mx.toFixed(1)} ${py.toFixed(1)} ${mx.toFixed(1)} ${yy.toFixed(1)} ${x.toFixed(1)} ${yy.toFixed(1)}`;
    });
    const area = pts.length ? `${d} L${pts[pts.length - 1][0].toFixed(1)} ${H0} L${pts[0][0].toFixed(1)} ${H0} Z` : '';
    svg.replaceChildren(
      s('defs', {}, s('linearGradient', { id: 'tchFill', x1: 0, y1: 0, x2: 0, y2: 1 }, s('stop', { offset: '0', class: 'tch-s0' }), s('stop', { offset: '1', class: 'tch-s1' }))),
      ...[.25, .5, .75].map(f => s('path', { class: 'tch-grid', d: `M0 ${(TOP + (H0 - TOP - BOT) * f).toFixed(1)}H${W0}` })),
      first > 0 ? s('rect', { class: 'tch-before', x: 0, y: 0, width: (xOf(first, n) - 6).toFixed(1), height: H0 }) : null,
      area ? s('path', { class: 'tch-area', d: area, fill: 'url(#tchFill)' }) : null,
      d ? s('path', { class: 'tch-glow', d }) : null,
      d ? s('path', { class: 'tch-line', d, pathLength: 1 }) : null,
      // one day so far (installed today): a dot, not a line
      pts.length === 1 ? s('circle', { class: 'tch-dot', cx: pts[0][0].toFixed(1), cy: pts[0][1].toFixed(1), r: 5 }) : null);
    // the days before ABA was installed, when they're a good part of the chart
    fill(before, first > 4 ? h('span', t('chart.beforeAba')) : null);
    // with nothing to show, "Nothing touched a bait..." sits mid-chart: the label goes to the top, or they overlapped
    before.classList.toggle('top', T.total === 0);
    before.style.setProperty('--w', first > 4 ? (xOf(first, n) / W0 * 100) + '%' : '0%');
    // The catches: a diamond above the day, a thin stem down to the line.
    const byDay = new Map();
    for (const c of T.catches) { const l = byDay.get(c.date) || []; l.push(c); byDay.set(c.date, l); }
    fill(marks, [...byDay.entries()].map(([dd, cs]) => {
      const i = T.days.findIndex(x => x.date === dd); if (i < 0) return null;
      const x = xOf(i, n) / W0 * 100, top = y(vals[i]) / H0 * 100;
      const words = t('chart.mark', { day: dayWords(dd, today), what: cs.map(c => catchLabel(c.label)).join(', ') });
      return h('button.tch-m', { type: 'button', 'aria-label': words, vars: { '--x': x + '%', '--y': top + '%' },
        on: { click: () => app.openAlert(cs[cs.length - 1].alertId), focus: () => show(i, dayTip(i)), blur: hide, pointerenter: () => show(i, dayTip(i)) } }, h('i'));
    }));
    // dates under it: the first day shown, three between, today
    const at = [first < 0 ? 0 : first, ...[1, 2, 3].map(k => Math.round((n - 1) * k / 4)).filter(i => i > first + 2), n - 1];
    fill(axis, [...new Set(at)].map(i => h('span', { vars: { '--x': xOf(i, n) / W0 * 100 + '%' } }, dayWords(T.days[i].date, today))));
    const caught = T.catches.length;
    plot.setAttribute('aria-label', t('chart.aria', { n: T.total, q: T.quiet, c: caught }));
    note.textContent = T.total === 0 ? t('chart.none30') : '';
    note.hidden = T.total !== 0;
    if (!drawn && !reduced) { el.classList.add('draw'); requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('in'))); } else el.classList.add('in');
    drawn = true;
  }
  return { el, legend, update };
}
