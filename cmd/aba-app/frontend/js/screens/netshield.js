// Settings › NetShield: ABA's DNS filter. A hero (on/off, today's blocks as
// a ring by kind, pause), the lists behind an expander (collapsed: a row of
// pucks, one per kind; open: every list with its switch), what was blocked
// lately (each with Unblock), and the sites you unblocked.
//
// Every name here (a blocked site, an unblocked one) came from a lookup some
// program made: text nodes only, as everywhere.
import { h, fill, ago, date } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, toggle, button, toast, said, field } from '../ui.js';
import { PC } from '../os.js';
import { paint } from '../theme.js';

// What each kind of list looks like.
export const KIND = {
  malware: ['virus', COLORS.red], ads: ['megaphone', COLORS.amber], telemetry: ['radar', COLORS.teal], adult: ['heart', '#ff8fb1'],
  gambling: ['dice', COLORS.amber], social: ['social', COLORS.ice], piracy: ['skull', COLORS.ink], bypass: ['route', COLORS.ice],
};
export const kindIcon = id => KIND[id] || ['netshield', COLORS.green];
const fmt = n => (n || 0).toLocaleString('en-US');
const NS = 'http://www.w3.org/2000/svg';
const PAUSES = [['15', '15 min'], ['60', '1 hour'], ['240', '4 hours']];

export const checkSite = v => !v ? 'Type a site, like example.com.'
  : /^(https?:\/\/)?(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]*[a-z][a-z0-9-]*\.?(:\d+)?([/?#].*)?$/i.test(v.trim()) ? '' : 'That isn’t a site’s name (like example.com).';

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
    said(r, on ? 'NetShield is on.' : 'NetShield is off.', "Couldn't change NetShield.");
    after(); return r.ok;
  }
  async function pause(arg) {
    const r = await act('netshield-pause', '', arg);
    said(r, arg === 'off' ? 'NetShield is blocking again.' : 'NetShield is paused.', "Couldn't pause it.");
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
    const state = !on ? ['Off', '0'] : paused ? [`Paused until ${hm(n.pausedUntil)}`, '0'] : n.filtering ? ['On · filtering', '1'] : ['Starting', '0'];
    const byKind = n.lists.filter(l => l.blockedToday > 0).map(l => [l.id, l.blockedToday]).sort((a, b) => b[1] - a[1]);
    const legend = byKind.slice(0, 4).map(([id, c]) => { const l = n.lists.find(x => x.id === id); return h('li', h('i', { data: { k: id } }), h('span', l ? l.label : id), h('b', fmt(c))); });
    const dot = byKind.length ? null : h('li.dim', h('span', on ? 'Nothing blocked yet today' : 'Nothing is blocked while it’s off'));
    for (const li of legend) paint(li.querySelector('i'), 'background', kindIcon(li.querySelector('i').dataset.k)[1]);
    fill(hero,
      h('div.nh-top', tile('netshield', COLORS.green, 't-xl', { live: true }),
        h('div.nh-t', h('div.nh-name', h('h3', 'NetShield'), h('span.state', { data: { on: state[1] } }, state[0])),
          h('p', PC('Blocks malware, scams, ads and trackers for every app on this PC: the sites never load.'))),
        toggle(on, 'NetShield', setOn)),
      on && !n.filtering && !paused && n.problem ? h('p.nh-warn', line('warn'), h('span', cap(n.problem) + '.')) : null,
      h('div.nh-mid', { class: on ? '' : 'off' },
        h('div.nh-ring', ring(byKind, n.today.blocked), h('div', h('b', fmt(n.today.blocked)), h('span', 'blocked today'))),
        h('div.nh-legend', h('ul', legend.length ? legend : dot),
          on && n.today.answered ? h('p.fine', `${fmt(n.today.answered)} other lookups passed to your DNS servers today, ${Math.round(n.today.avgMs)} ms each on average.`) : null)),
      on ? h('div.nh-pause', paused
        ? [h('span', line('snow'), `Nothing is blocked until ${hm(n.pausedUntil)}.`), button('Resume now', { icon: 'play', cls: 'sm primary', onClick: () => pause('off') })]
        : [h('span', 'Pause for'), h('div.nh-pb', PAUSES.map(([m, t]) => button(t, { cls: 'sm', onClick: () => pause(m) })))]) : null);
  }

  /* ---- the lists, behind an expander ---- */
  async function setList(id, on, label) {
    const r = await act('netshield-list', id, on ? 'on' : 'off');
    said(r, `${label}: ${on ? 'blocked' : 'not blocked'}.`, "Couldn't change it.");
    after(); return r.ok;
  }
  function drawLists() {
    const n = N, onN = n.lists.filter(l => l.on).length;
    const head = h('button.nl-head', { type: 'button', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'nl-all', on: { click: () => { open = !open; drawLists(); } } },
      h('div', h('h3', 'What to block'), h('span', `${onN} of ${n.lists.length} lists on${n.names ? ' · ' + fmt(n.names) + ' sites' : ''}`)),
      h('span.nl-tog', open ? 'Done' : 'Choose', line(open ? 'up' : 'down')));
    lists.classList.toggle('open', open);
    if (!open) {
      fill(lists, head, h('div.nl-pucks', n.lists.map(l => {
        const [ic, c] = kindIcon(l.id);
        return h('button.nl-puck', { type: 'button', class: l.on ? 'on' : '', title: l.says, data: { list: l.id }, on: { click: () => { open = true; drawLists(); } } },
          tile(ic, c, 't-lg', { live: l.on }), h('b', short(l.label)), h('span', l.on ? (l.blockedToday ? fmt(l.blockedToday) + ' today' : 'On') : 'Off'));
      })), h('p.fine', 'Lists by ', h('b', 'HaGeZi'), PC(' (GPL-3.0), fetched by this PC once a day. '), n.lists.some(l => l.on && l.problem) ? h('span.nl-prob', 'A list didn’t update: the copy in use stays.') : null));
      return;
    }
    fill(lists, head, h('ul.nl-all', { id: 'nl-all' }, n.lists.map(l => {
      const [ic, c] = kindIcon(l.id);
      const meta = l.problem && l.on ? h('em.bad', l.problem) : l.names ? h('em', `${fmt(l.names)} sites${l.updated ? ' · updated ' + ago(l.updated) : ''}`) : h('em', l.on ? 'Downloading…' : 'Downloaded when you switch it on');
      return h('li', { class: l.on ? 'on' : '', data: { list: l.id } }, tile(ic, c, 't-lg', { live: l.on }),
        h('div.nl-t', h('b', l.label, l.recommended ? h('small', 'Recommended') : null), h('p', l.says), l.caveat ? h('p.cav', line('warn'), h('span', l.caveat)) : null, meta),
        toggle(l.on, l.label, on => setList(l.id, on, l.label)));
    })), h('div.nl-foot', h('p.fine', 'Every list is ', h('b', 'HaGeZi’s DNS blocklists'), ' (github.com/hagezi/dns-blocklists, GPL-3.0). Updates, sign-ins and ABA’s own sites are never blocked.'),
      button('Update now', { icon: 'refresh', cls: 'sm ghost', onClick: async () => { const r = await act('netshield-update'); said(r, 'The lists are up to date.', "Couldn't update them."); after(); } })));
  }

  /* ---- lately blocked ---- */
  async function unblock(name) {
    const r = await act('netshield-allow', '', name);
    said(r, `${name} is unblocked.`, "Couldn't unblock it.");
    after();
  }
  function drawRecent() {
    const n = N;
    fill(recent, h('div.ph', h('h3', 'Lately blocked'), n.recent.length ? h('button.lnk.dim', { type: 'button', on: { click: async () => { const r = await act('netshield-forget'); said(r, 'Cleared.', "Couldn't clear it."); after(); } } }, 'Clear') : null),
      n.recent.length ? h('ul.nr-list', n.recent.slice(0, 7).map(b => {
        const [ic, c] = kindIcon(b.category); const lab = (n.lists.find(l => l.id === b.category) || {}).label || b.category;
        return h('li', tile(ic, c, 't-sm'), h('div', h('b', { title: b.name }, b.name), h('span', lab + (b.count > 1 ? ` · ${b.count}×` : '') + ' · ' + ago(b.time))),
          button('Unblock', { cls: 'sm ghost', title: 'Unblock ' + (b.listed || b.name) + ' and everything under it', onClick: () => unblock(b.listed || b.name) }));
      })) : h('div.nr-empty', tile('netshield', COLORS.dim, 't-lg'), h('p', n.on ? 'Nothing blocked lately. When a site is blocked it shows here, with a button to let it through.' : 'Turn NetShield on to see what it blocks.')));
  }

  /* ---- unblocked sites ---- */
  const site = field('Unblock a site', { placeholder: 'example.com', mono: true, max: 253, check: checkSite, onEnter: () => add() });
  async function add() {
    if (!site.ok()) return;
    const r = await act('netshield-allow', '', site.value.trim());
    if (r.ok) { site.clear(); toast(r.message || 'Unblocked.', 'ok'); after(); } else site.error(r.message || "Couldn't unblock it.");
  }
  function drawAllow() {
    const n = N;
    fill(allow, h('div.ph', h('h3', 'Sites you unblocked'), h('span.hint', `${n.allow.length} of ${n.maxAllow}`)),
      h('div.na-add', site.el, button('Unblock', { icon: 'unlock', cls: 'sm', onClick: add })),
      n.allow.length ? h('ul.na-list', n.allow.map(a => h('li', h('span', { title: a }, a), h('button.na-x', { type: 'button', 'aria-label': 'Block ' + a + ' again', title: 'Let the lists block it again',
        on: { click: async () => { const r = await act('netshield-unallow', '', a); said(r, `${a} is up to the lists again.`, "Couldn't change it."); after(); } } }, line('x')))))
        : h('p.fine', 'A site you unblock opens again, with everything under it. Give it up to a minute.'),
      h('p.fine.na-doh', line('lock'), h('span', 'Browsers set to use their own secure DNS skip NetShield. ABA asks Firefox not to; in Chrome or Edge, leave “Use secure DNS” on its automatic setting.')));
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
// The pucks' short names.
const SHORT = { 'Malware, phishing & scams': 'Malware', 'Ads & trackers': 'Ads', 'Device telemetry': 'Telemetry', 'Adult content (NSFW)': 'Adult', 'DNS bypass (encrypted DNS, VPNs, proxies)': 'Bypass', 'Social media': 'Social' };
export const short = l => SHORT[l] || l;
// "14:30": when a pause ends.
const hm = v => { const d = date(v); return d ? `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : ''; };
