// Settings › NetShield: ABA's DNS filter. A hero (on/off, today's blocks as
// a ring by kind, pause), the lists behind an expander (collapsed: a row of
// pucks, one per kind; open: every list with its switch), what was blocked
// lately (each with Unblock), and the sites you unblocked.
//
// Every name here (a blocked site, an unblocked one) came from a lookup some
// program made: text nodes only, as everywhere.
import { h, fill, ago, date } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, toggle, button, toast, said, field, words } from '../ui.js';
import { t, tx, goT, goN, num, language } from '../i18n.js';
import { listLabel, listShort, listSays, listCaveat, listWarn, listKind } from '../words.js';
import { paint } from '../theme.js';

// What each kind of list looks like.
export const KIND = {
  malware: ['virus', COLORS.red], ads: ['megaphone', COLORS.amber], telemetry: ['radar', COLORS.teal], adult: ['heart', '#ff8fb1'],
  gambling: ['dice', COLORS.amber], social: ['social', COLORS.ice], piracy: ['skull', COLORS.ink], bypass: ['route', COLORS.ice],
};
export const kindIcon = id => KIND[id] || ['netshield', COLORS.green];
const fmt = n => num(n || 0);
const NS = 'http://www.w3.org/2000/svg';
const PAUSES = [['15', 'ns.p15'], ['60', 'ns.p60'], ['240', 'ns.p240']];

export const checkSite = v => !v ? t('ns.typeSite')
  : /^(https?:\/\/)?(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]*[a-z][a-z0-9-]*\.?(:\d+)?([/?#].*)?$/i.test(v.trim()) ? '' : t('ns.notSite');

export function createShield(app, pane) {
  let N = null, open = false;
  const act = (kind, id = '', arg = '') => app.bridge.act(kind, id, arg);
  const after = () => app.reload('settings', true);

  const hero = enter(h('div.panel.ns-hero'), 'up', .2);
  const lists = enter(h('div.panel.ns-lists'), 'up', .3);
  const recent = enter(h('div.panel.ns-recent'), 'right', .26);
  const allow = enter(h('div.panel.ns-allow'), 'right', .36);
  pane.append(hero, recent, lists, allow);

  /* ---- the hero ---- */
  async function setOn(on) {
    const r = await act('netshield', '', on ? 'on' : 'off');
    said(r, on ? t('ns.onToast') : t('ns.offToast'), t('ns.cantChange'));
    after(); return r.ok;
  }
  async function pause(arg) {
    const r = await act('netshield-pause', '', arg);
    said(r, arg === 'off' ? t('ns.blockingAgain') : t('ns.pausedToast'), t('ns.cantPause'));
    after();
  }
  function ring(byKind, total) {
    const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 120 120');
    const bg = document.createElementNS(NS, 'circle'); for (const [k, v] of [['cx', 60], ['cy', 60], ['r', 50], ['class', 'r0']]) bg.setAttribute(k, v); svg.append(bg);
    let at = 0;
    for (const [id, n] of byKind) {
      const frac = total ? n / total : 0; if (frac <= 0) continue;
      const c = document.createElementNS(NS, 'circle');
      for (const [k, v] of [['cx', 60], ['cy', 60], ['r', 50], ['pathLength', 1000], ['stroke-dasharray', `${Math.max(4, frac * 1000 - 6)} 1000`], ['stroke-dashoffset', String(-at * 1000)], ['class', 'r1']]) c.setAttribute(k, v);
      paint(c, 'stroke', kindIcon(id)[1]); svg.append(c); at += frac;
    }
    return svg;
  }
  function drawHero() {
    const n = N, on = n.on, paused = !!n.pausedUntil;
    const state = !on ? [t('ui.off'), '0'] : paused ? [t('ns.pausedUntil', { time: hm(n.pausedUntil) }), '0'] : n.filtering ? [t('ns.filtering'), '1'] : [t('ns.starting'), '0'];
    const byKind = n.lists.filter(l => l.blockedToday > 0).map(l => [l.id, l.blockedToday]).sort((a, b) => b[1] - a[1]);
    const legend = byKind.slice(0, 4).map(([id, c]) => { const l = n.lists.find(x => x.id === id); return h('li', h('i', { data: { k: id } }), h('span', l ? listLabel(l) : id), h('b', fmt(c))); });
    const dot = byKind.length ? null : h('li.dim', h('span', on ? t('ns.nothingYet') : t('ns.nothingOff')));
    for (const li of legend) paint(li.querySelector('i'), 'background', kindIcon(li.querySelector('i').dataset.k)[1]);
    fill(hero,
      h('div.nh-top', tile('netshield', COLORS.green, 't-xl', { live: true }),
        h('div.nh-t', h('div.nh-name', h('h3', 'NetShield'), h('span.state', { data: { on: state[1] } }, state[0])),
          h('p', t('ns.heroText'))),
        toggle(on, 'NetShield', setOn)),
      on && !n.filtering && !paused && n.problem ? h('p.nh-warn', line('warn'), h('span', goN(cap(n.problem) + '.'))) : null,
      h('div.nh-mid', { class: on ? '' : 'off' },
        h('div.nh-ring', ring(byKind, n.today.blocked), h('div', h('b', fmt(n.today.blocked)), h('span', t('ns.blockedToday', { n: n.today.blocked })))),
        h('div.nh-legend', h('ul', legend.length ? legend : dot),
          on && n.today.answered ? h('p.fine', t('ns.answered', { n: n.today.answered, ms: Math.round(n.today.avgMs) })) : null)),
      on ? h('div.nh-pause', paused
        ? [h('span', line('snow'), t('ns.pausedText', { time: hm(n.pausedUntil) })), button(t('ns.resume'), { icon: 'play', cls: 'sm primary', onClick: () => pause('off') })]
        : [h('span', t('ns.pauseFor')), h('div.nh-pb', PAUSES.map(([m, k]) => button(t(k), { cls: 'sm', onClick: () => pause(m) })))]) : null);
  }

  /* ---- the lists, behind an expander ---- */
  async function setList(id, on, label) {
    const r = await act('netshield-list', id, on ? 'on' : 'off');
    said(r, t(on ? 'ns.listOn' : 'ns.listOff', { label }), t('ns.cantChangeIt'));
    after(); return r.ok;
  }
  function drawLists() {
    const n = N, onN = n.lists.filter(l => l.on).length;
    const head = h('button.nl-head', { type: 'button', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'nl-all', on: { click: () => { open = !open; drawLists(); } } },
      h('div', h('h3', t('ns.whatToBlock')), h('span', n.names ? t('ns.listsOnSites', { on: onN, n: n.lists.length, sites: n.names }) : t('ns.listsOn', { on: onN, n: n.lists.length }))),
      h('span.nl-tog', open ? t('ns.done') : t('ns.choose'), line(open ? 'up' : 'down')));
    lists.classList.toggle('open', open);
    if (!open) {
      fill(lists, head, h('div.nl-pucks', n.lists.map(l => {
        const [ic, c] = kindIcon(l.id);
        return h('button.nl-puck', { type: 'button', class: l.on ? 'on' : '', title: listSays(l), 'aria-pressed': l.on ? 'true' : 'false', data: { list: l.id }, on: { click: () => { open = true; drawLists(); } } },
          tile(ic, c, 't-lg', { live: l.on }), h('b', listShort(l.id, l.label)), h('span', l.on ? (l.blockedToday ? t('ns.today', { n: l.blockedToday }) : t('ui.on')) : t('ui.off')));
      })), h('p.fine', ...tx('ns.listsBy', { who: h('b', 'HaGeZi') }), ' ', n.lists.some(l => l.on && l.problem) ? h('span.nl-prob', t('ns.listStale')) : null));
      return;
    }
    fill(lists, head, h('ul.nl-all', { id: 'nl-all' }, n.lists.map(l => {
      const [ic, c] = kindIcon(l.id);
      const meta = l.problem && l.on ? h('em.bad', goN(l.problem)) : l.names ? h('em', l.updated ? t('ns.sitesUpdated', { n: l.names, ago: ago(l.updated) }) : t('ns.sites', { n: l.names })) : h('em', l.on ? t('ns.downloading') : t('ns.downloadedWhen'));
      return h('li', { class: l.on ? 'on' : '', data: { list: l.id } }, tile(ic, c, 't-lg', { live: l.on }),
        h('div.nl-t', h('b', listLabel(l), l.recommended ? h('small', t('btn.recommended')) : null), h('p', listSays(l)), l.caveat ? h('p.cav', line('warn'), h('span', listCaveat(l))) : null, meta),
        toggle(l.on, listLabel(l), on => setList(l.id, on, listLabel(l))));
    })), h('div.nl-foot', h('p.fine', ...tx('ns.every', { lists: h('b', t('ns.hagezi')) })),
      button(t('ns.updateNow'), { icon: 'refresh', cls: 'sm ghost', onClick: async () => { const r = await act('netshield-update'); said(r, t('ns.upToDate'), t('ns.cantUpdate')); after(); } })));
  }

  /* ---- lately blocked ---- */
  async function unblock(name) {
    const r = await act('netshield-allow', '', name);
    said(r, t('ns.unblocked', { name }), t('ns.cantUnblock'));
    after();
  }
  function drawRecent() {
    const n = N;
    fill(recent, h('div.ph', h('h3', t('ns.lately')), n.recent.length ? h('button.lnk.dim', { type: 'button', on: { click: async () => { const r = await act('netshield-forget'); said(r, t('ns.cleared'), t('ns.cantClear')); after(); } } }, t('ns.clear')) : null),
      n.recent.length ? h('ul.nr-list', n.recent.slice(0, 7).map(b => {
        const [ic, c] = kindIcon(b.category); const l = n.lists.find(x => x.id === b.category); const lab = l ? listLabel(l) : b.category;
        return h('li', tile(ic, c, 't-sm'), h('div', h('b', { title: b.name }, b.name), h('span', [lab, b.count > 1 ? t('ns.times', { n: b.count }) : '', ago(b.time)].filter(Boolean).join(' · '))),
          button(t('ns.unblock'), { cls: 'sm ghost', title: t('ns.unblockTitle', { name: b.listed || b.name }), onClick: () => unblock(b.listed || b.name) }));
      })) : h('div.nr-empty', tile('netshield', COLORS.dim, 't-lg'), h('p', n.on ? t('ns.nothingLately') : t('ns.turnOnToSee'))));
  }

  /* ---- unblocked sites ---- */
  const site = field(t('ns.unblockSite'), { placeholder: 'example.com', mono: true, max: 253, check: checkSite, onEnter: () => add() });
  async function add() {
    if (!site.ok()) return;
    const r = await act('netshield-allow', '', site.value.trim());
    if (r.ok) { site.clear(); toast(words(r, t('ns.unblockedShort'), ''), 'ok'); after(); } else site.error(words(r, '', t('ns.cantUnblock')));
  }
  function drawAllow() {
    const n = N;
    fill(allow, h('div.ph', h('h3', t('ns.youUnblocked')), h('span.hint', t('ns.ofMax', { n: n.allow.length, max: n.maxAllow }))),
      h('div.na-add', site.el, button(t('ns.unblock'), { icon: 'unlock', cls: 'sm', onClick: add })),
      n.allow.length ? h('ul.na-list', n.allow.map(a => h('li', h('span', { title: a }, a), h('button.na-x', { type: 'button', 'aria-label': t('ns.blockAgain', { name: a }), title: t('ns.blockAgainTitle'),
        on: { click: async () => { const r = await act('netshield-unallow', '', a); said(r, t('ns.upToLists', { name: a }), t('ns.cantChangeIt')); after(); } } }, line('x')))))
        : h('p.fine', t('ns.unblockNote')),
      h('p.fine.na-doh', line('lock'), h('span', t('ns.doh'))));
  }

  return {
    update(n) {
      if (!n) return; N = n;
      drawHero(); drawLists(); drawRecent(); drawAllow();
      for (const p of [recent, lists, allow]) p.classList.toggle('dim', !n.on);
    },
  };
}

const cap = t => t ? t[0].toUpperCase() + t.slice(1) : t;
// The pucks' short names: words.js listShort (by the list's ID).
// "14:30": when a pause ends.
const hm = v => { const d = date(v); return d ? `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : ''; };
