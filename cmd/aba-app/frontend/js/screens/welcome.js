// The welcome tour: the first time ABA opens after it's installed (and from
// Settings › Upkeep any time). Steps over the bait web: what ABA does,
// phone alerts (a quick ntfy setup, optional), the clipboard and miner
// traps, ransomware undo (where it works), NetShield's lists (where it
// works), automatic updates, then the safe test with its live freeze.
//
// Setup asks nothing: it leaves the extras off and the tour asks
// (app.tourLeft(): what the install left, package tour). Those steps come
// with the recommended choice already made (both traps on, NetShield's
// malware and ads lists), and Next turns it on: accepting is one click a
// step. Skip leaves them off, and Home says "Finish setting up" until the
// tour is gone through to its end (SetupLeft: what's still owed, such as a
// "Turn on" that failed, keeps it there). What an administrator chose
// on Setup's command line isn't asked again.
// Skippable at every step; seen or skipped, it doesn't come up by itself
// again (WelcomeDone).
import { h, $, fill } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { button, toggle, toast, field, said, words } from '../ui.js';
import { checks } from './settings.js';
import { kindIcon } from './netshield.js';
import { t, tx, num, language } from '../i18n.js';
import { host } from '../os.js';
import { listLabel, listShort, listSays, listCaveat, listWarn, listKind, list } from '../words.js';

const ALL_STEPS = ['web', 'phone', 'traps', 'undo', 'shield', 'updates', 'test'];
let STEPS = ALL_STEPS.filter(x => x !== 'shield' && x !== 'undo');

// A topic nobody will guess (the ntfy topic works like a password).
function newTopic() {
  const A = 'abcdefghijkmnpqrstuvwxyz23456789'; const r = new Uint8Array(14); crypto.getRandomValues(r);
  return 'aba-' + [...r].map(x => A[x % A.length]).join('');
}

export function createWelcome(app) {
  const el = $('#welcome');
  const dots = h('ol.wl-dots', { 'aria-hidden': 'true' });
  const count = h('span.wl-count');
  const body = h('div.wl-body', { 'aria-live': 'polite' }), hero = h('div.wl-hero', { 'aria-hidden': 'true' });
  const backB = button(t('wl.back'), { icon: 'back', cls: 'sm ghost', onClick: async () => go(i - 1) });
  const nextB = button(t('wl.next'), { cls: 'sm primary', onClick: async () => { await settle(STEPS[i]); go(i + 1); } });
  nextB.append(line('chev'));
  const skip = h('button.lnk.dim.wl-skip', { type: 'button', on: { click: () => close() } }, t('wl.skipTour'));
  const card = h('div.panel.wl-card', { role: 'dialog', 'aria-modal': 'true', 'aria-label': t('wl.welcome') },
    h('div.wl-top', dots, count, skip), body, h('div.wl-foot', backB, nextB));
  el.append(h('div.wl-shade'), hero, card);

  let i = 0, open = false, st = null, sn = null, prevFocus = null;
  // Setup mode: what the install left to ask (owed), and what the steps show
  // chosen for it until Next (stage). Empty owed: the tour as a tour.
  let owed = [], asked = [], stage = {};
  const asks = it => owed.includes(it);
  const topic = field(t('wl.topic'), { mono: true, max: 64, check: checks.topic, hint: t('wl.topicHint') });

  async function show() {
    if (open) return; open = true; i = 0; prevFocus = document.activeElement;
    [st, sn] = await Promise.all([app.bridge.settings().catch(() => null), app.bridge.snapshot().catch(() => null)]);
    topic.value = newTopic();
    owed = app.tourLeft().slice(); asked = owed.slice();
    stage = { clipboard: true, miners: true, shield: true, undo: true,
      lists: new Set(st && st.netshield ? st.netshield.lists.filter(l => l.recommended).map(l => l.id) : ['malware', 'ads']) };
    const has = { shield: !!(st && st.netshield && st.netshield.supported), undo: !!(st && st.undo && st.undo.supported) };
    if (owed.length) {
      const trapsLeft = (asks('clipboard') && st && st.clipboard.supported) || (asks('miners') && st && st.miners.supported);
      STEPS = ALL_STEPS.filter(x => ({ phone: asks('phone'), traps: trapsLeft, undo: asks('undo') && has.undo, shield: asks('netshield') && has.shield,
        updates: asks('updates') && !!(st && st.update && st.update.updatable) })[x] ?? true);
      // (what this system has no step for isn't owed: there's nothing to turn on)
      const stepFor = { phone: 'phone', clipboard: 'traps', miners: 'traps', undo: 'undo', netshield: 'shield', updates: 'updates' };
      owed = owed.filter(it => STEPS.includes(stepFor[it]) && (stepFor[it] !== 'traps' || (st && st[it].supported)));
    } else STEPS = ALL_STEPS.filter(x => (x !== 'shield' || has.shield) && (x !== 'undo' || has.undo));
    skip.textContent = owed.length ? t('wl.skipNow') : t('wl.skipTour');
    fill(dots, STEPS.map(() => h('li', h('i'))));
    el.hidden = false; document.body.classList.add('touring');
    for (const s of document.querySelectorAll('#rail, #stage, #wc')) s.inert = s.id !== 'wc';
    app.sceneGo('welcome');
    document.addEventListener('keydown', onKey, true);
    draw(true);
  }
  async function close(after) {
    if (!open) return; open = false;
    document.removeEventListener('keydown', onKey, true);
    el.classList.add('out');
    await app.bridge.welcomeDone();
    setTimeout(() => { el.hidden = true; el.classList.remove('out'); }, 420);
    document.body.classList.remove('touring');
    for (const s of document.querySelectorAll('#rail, #stage')) s.inert = false;
    app.sceneGo();
    topic.clear();
    if (after) await after(); else if (prevFocus && prevFocus.isConnected) prevFocus.focus();
  }
  function onKey(e) {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); return; }
    if (e.key !== 'Tab') return; // keep the focus in the tour
    const f = [...card.querySelectorAll('button:not([disabled]),input:not([disabled]),[tabindex="0"]')].filter(x => x.offsetParent);
    if (!f.length) return; const k = f.indexOf(document.activeElement);
    if (e.shiftKey && k <= 0) { e.preventDefault(); f[f.length - 1].focus(); } else if (!e.shiftKey && k === f.length - 1) { e.preventDefault(); f[0].focus(); }
  }
  function go(n) {
    if (n < 0) return;
    if (n >= STEPS.length) { finished(); close(); return; }
    i = n; if (STEPS[i] === 'test') finished(); draw(true);
  }
  // Every question was answered (the last step is the test): only what didn't turn on is still owed.
  function finished() { if (!asked.length) return; asked = []; app.setupLeft(owed.slice()); }

  // Next on a step that asks what the install left: what it shows is chosen.
  // (An action that fails says so; it stays off, and Home asks again.)
  async function settle(step) {
    if (!owed.length) return;
    const fail = (r, what) => { if (!r.ok) toast(words(r, '', t('wl.cantTurnOn', { what })), 'bad'); return r.ok; };
    const done = it => { owed = owed.filter(x => x !== it); };
    if (step === 'phone') done('phone');
    if (step === 'updates') done('updates');
    if (step === 'traps') {
      for (const [it, name] of [['clipboard', t('setup.clipboard')], ['miners', t('setup.miners')]]) {
        if (!asks(it)) continue;
        if (stage[it] && !fail(await app.bridge.act(it, '', 'on'), name)) continue;
        done(it);
      }
    }
    if (step === 'undo' && asks('undo')) {
      if (!stage.undo || fail(await app.bridge.act('undo', '', 'on'), t('setup.undo'))) done('undo');
    }
    if (step === 'shield' && asks('netshield')) {
      let ok = true;
      if (stage.shield) for (const id of stage.lists) ok = fail(await app.bridge.act('netshield-list', id, 'on'), t('setup.netshield')) && ok;
      if (ok) done('netshield');
    }
    if (step === 'traps' || step === 'shield' || step === 'undo') { st = await app.bridge.settings().catch(() => st); app.reload('settings', true); app.refresh(); }
  }
  // What Next does on this step: turn on what it shows chosen, or just go on.
  function nextWords() {
    if (i === STEPS.length - 1) return t('wl.finish');
    if (i === 0) return t('wl.showAround');
    const step = STEPS[i];
    const turnsOn = (step === 'traps' && ['clipboard', 'miners'].some(it => asks(it) && stage[it] && st && st[it].supported))
      || (step === 'shield' && asks('netshield') && stage.shield && stage.lists.size > 0)
      || (step === 'undo' && asks('undo') && stage.undo);
    return turnsOn ? t('wl.turnOnContinue') : t('wl.next');
  }
  const setNext = () => { nextB.querySelector('span').textContent = nextWords(); };
  // A switch for what the install left: it only changes what Next turns on.
  const staged = (on, label, put) => toggle(on, label, async v => { put(v); setNext(); return true; });
  const pending = () => h('p.wl-or.wl-note', ...tx('wl.pending', { skip: h('b', t('wl.skipNow')) }));

  const sw = (kind, name) => async on => {
    const r = await app.bridge.act(kind, '', on ? 'on' : 'off');
    if (!r.ok) toast(words(r, '', t('sw.cant', { name })), 'bad');
    st = await app.bridge.settings().catch(() => st);
    app.reload('settings', true);
    return r.ok;
  };

  function draw(anim) {
    const step = STEPS[i];
    el.dataset.step = step;
    [...dots.children].forEach((d, k) => { d.classList.toggle('done', k < i); d.classList.toggle('now', k === i); });
    count.textContent = t('wl.count', { i: i + 1, n: STEPS.length });
    backB.hidden = i === 0;
    setNext();
    const s = { web, phone, traps, undo, shield, updates, test }[step]();
    fill(body, s.body); fill(hero, s.hero || null);
    if (anim) { for (const x of [body, hero]) { x.classList.remove('in'); void x.offsetWidth; x.classList.add('in'); } }
    const first = body.querySelector('h2'); if (first) { first.tabIndex = -1; first.focus({ preventScroll: true }); }
  }

  /* ---- 1: the bait web ---- */
  function web() {
    const n = sn ? sn.baits.total : 0;
    return {
      body: [h('p.wl-kick', 'A Better Antivirus'), h('h2', t('wl.welcome')),
        h('p.wl-text', t('wl.webText')),
        h('div.wl-facts',
          h('div', tile('hook', COLORS.green, 't-lg', { live: true }), h('b', n ? num(n) : t('wl.your')), h('span', n ? t('wl.planted', { n }) : t('wl.baits'))),
          h('div', tile('snow', COLORS.ice, 't-lg', { live: true }), h('b', t('wl.tenth')), h('span', t('wl.toFreeze'))),
          h('div', tile('shield', COLORS.green, 't-lg', { live: true }), h('b', t('wl.yourCall')), h('span', t('wl.killOrLet'))))],
    };
  }

  /* ---- 2: phone alerts ---- */
  function phone() {
    const ph = st && st.phone;
    const on = ph && ph.on;
    const setUp = button(t('wl.setUp'), { icon: 'bell', cls: 'sm', onClick: async () => {
      if (!topic.ok()) return;
      const r = await app.bridge.act('phone-set', '', JSON.stringify({ kind: 'ntfy', ntfy: { server: 'https://ntfy.sh', topic: topic.value, token: '' } }));
      if (said(r, t('wl.savedTest'), t('wl.cantSetUp'))) { topic.clear(); st = await app.bridge.settings().catch(() => st); app.reload('settings', true); draw(false); }
    } });
    return {
      body: [h('p.wl-kick', t('wl.optional')), h('h2', t('wl.phoneTitle')),
        on ? [h('p.wl-text', ...tx('wl.phoneOn', { how: h('b', ph.describe || ph.via) })),
          h('div.wl-done', line('check'), t('wl.allSet'))]
          : [h('p.wl-text', t('wl.phoneText')),
            h('ol.wl-how', h('li', h('b', '1'), t('wl.step1')), h('li', h('b', '2'), t('wl.step2'))),
            topic.el, h('div.wl-btns', setUp, h('span.wl-or', t('wl.otherWays'))), language() === 'en' ? null : h('p.wl-or.wl-note', t('pf.english'))]],
      hero: h('div.wl-phone', h('div.phone', h('div.ph-notch'), h('div.ph-time', '14:02'),
        h('div.push', tile('bell', COLORS.green, 't-sm'), h('div', h('em', t('pf.pushNow', { app: 'NTFY' })), h('b', t('push.froze')), h('p', t('wl.pushText')))),
        h('div.push.p2', tile('bell', COLORS.green, 't-sm'), h('div', h('em', t('pf.pushNow', { app: 'NTFY' })), h('b', t('wl.pushCut')), h('p', t('wl.pushCutText')))))),
    };
  }

  /* ---- 3: clipper and miner traps ---- */
  function traps() {
    const rows = [];
    // (setup mode: only what the install left; what Setup was told stays as it is)
    const shows = it => st && st[it].supported && (!asked.length || asked.includes(it));
    const sw2 = (it, label, name) => asks(it) ? staged(stage[it], label, v => { stage[it] = v; }) : toggle(st[it].on, label, sw(it, name));
    if (shows('clipboard')) rows.push(h('div.wl-trap', tile('clipboard', COLORS.amber, 't-xl', { live: true }), h('div', h('b', t('trap.clipboard')), h('p', t('wl.clipText'))), sw2('clipboard', t('trap.clipboard'), t('setup.clipboard'))));
    if (shows('miners')) rows.push(h('div.wl-trap', tile('pick', COLORS.green, 't-xl', { live: true }), h('div', h('b', t('home.pill.miners')), h('p', t('wl.minerText'))), sw2('miners', t('home.pill.miners'), t('setup.miners'))));
    const waiting = asks('clipboard') || asks('miners');
    return {
      body: [h('p.wl-kick', t('wl.recOn')), h('h2', t('wl.moreTraps', { n: rows.length })),
        rows.length ? [h('p.wl-text', t('wl.trapsText')), rows, waiting ? pending() : null]
          : h('p.wl-text', t('wl.noTraps'))],
      hero: h('div.wl-orbs', tile('clipboard', COLORS.amber, 't-xl o1', { live: true }), tile('pick', COLORS.green, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 4: ransomware undo ---- */
  function undo() {
    const u = st.undo;
    const says = host.os === 'darwin' ? t('ud.saysMac') : t('ud.copySays', { h: u.everyHours, d: u.keepDays, cap: t('ud.pct', { n: u.capPercent }) });
    const sw3 = asks('undo') ? staged(stage.undo, t('ud.title'), v => { stage.undo = v; })
      : toggle(u.on, t('ud.title'), async on => { const ok = await sw('undo', t('setup.undo'))(on); draw(false); return ok; });
    return {
      body: [h('p.wl-kick', t('wl.recOn')), h('h2', t('wl.undoTitle')),
        h('p.wl-text', t('wl.undoText')),
        h('div.wl-trap', tile('history', COLORS.ice, 't-xl', { live: true }), h('div', h('b', t('ud.keepMine')), h('p', says + ' ' + t('wl.undoNever'))), sw3),
        h('p.wl-or.wl-note', t('wl.undoNote')), asks('undo') ? pending() : null],
      hero: h('div.wl-orbs', tile('history', COLORS.ice, 't-xl o1', { live: true }), tile('doc', COLORS.teal, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 5: NetShield ---- */
  function shield() {
    const n = st.netshield;
    const setList = id => async on => {
      const r = await app.bridge.act('netshield-list', id, on ? 'on' : 'off');
      if (!r.ok) toast(words(r, '', t('ns.cantChangeIt')), 'bad');
      st = await app.bridge.settings().catch(() => st); app.reload('settings', true); draw(false);
      return r.ok;
    };
    const intro = h('p.wl-text', t('wl.nsText'));
    const kick = h('p.wl-kick', t('wl.nsRec'));
    if (asks('netshield')) {
      // What the install left: chosen, not yet on.
      const sayWhat = () => !stage.shield ? t('wl.staysOff') : stage.lists.size ? t('wl.blocks', { what: list(n.lists.filter(l => stage.lists.has(l.id)).map(l => listKind(l.id, l.label))) }) : t('wl.noList');
      const say = h('p', sayWhat());
      const put = (id, v) => { if (v) stage.lists.add(id); else stage.lists.delete(id); say.textContent = sayWhat(); };
      const items = n.lists.map(l => { const [ic, c] = kindIcon(l.id); const li = h('li', { class: stage.lists.has(l.id) ? 'on' : '', title: l.caveat ? listSays(l) + ' ' + listCaveat(l) : listSays(l) }, tile(ic, c, 't-sm'), h('span', listShort(l.id, l.label), l.warn ? h('small.wl-warn', listWarn(l)) : null),
        staged(stage.lists.has(l.id), listLabel(l), v => { put(l.id, v); li.classList.toggle('on', v); })); return li; });
      return {
        body: [kick, h('h2', t('wl.nsTitle')), intro,
          h('div.wl-trap', tile('netshield', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'NetShield'), say),
            staged(stage.shield, 'NetShield', v => { stage.shield = v; say.textContent = sayWhat(); })),
          h('ul.wl-lists', items), pending()],
        hero: h('div.wl-orbs', tile('netshield', COLORS.green, 't-xl o1', { live: true }), tile('megaphone', COLORS.amber, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
      };
    }
    return {
      body: [kick, h('h2', t('wl.nsTitle')), intro,
        h('div.wl-trap', tile('netshield', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'NetShield'), h('p', n.on ? t('wl.nsOn', { what: list(n.lists.filter(l => l.on).map(l => listKind(l.id, l.label))) }) : t('wl.nsOff'))),
          toggle(n.on, 'NetShield', async on => { const ok = await sw('netshield', 'NetShield')(on); draw(false); return ok; })),
        h('ul.wl-lists', n.lists.map(l => { const [ic, c] = kindIcon(l.id);
          return h('li', { class: l.on ? 'on' : '', title: listSays(l) }, tile(ic, c, 't-sm'), h('span', listShort(l.id, l.label)), toggle(l.on, listLabel(l), setList(l.id))); }))],
      hero: h('div.wl-orbs', tile('netshield', COLORS.green, 't-xl o1', { live: true }), tile('megaphone', COLORS.amber, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 6: updates ---- */
  function updates() {
    const u = st && st.update;
    return {
      body: [h('p.wl-kick', t('wl.recOn')), h('h2', t('wl.updTitle')),
        h('p.wl-text', t('wl.updText')),
        u && u.updatable ? h('div.wl-trap', tile('update', COLORS.green, 't-xl', { live: true }), h('div', h('b', t('upd.autoTitle')), h('p', u.available ? t('wl.youHaveReady', { v: u.version, latest: u.latest }) : t('wl.youHave', { v: u.version }))), toggle(u.auto, t('upd.autoTitle'), sw('auto-update', t('wl.autoName'))))
          : h('div.wl-done', line('update'), t('wl.testBuild'))],
      hero: h('div.wl-orbs.one', tile('update', COLORS.green, 't-xl o1', { live: true })),
    };
  }

  /* ---- 7: the safe test ---- */
  function test() {
    const run = h('button.play.big', { type: 'button', 'aria-label': t('test.run'), on: { click: () => close(() => app.runTest()) } }, line('play'));
    return {
      body: [h('p.wl-kick', t('wl.last')), h('h2', t('wl.seeIt')),
        h('p.wl-text', t('wl.testText')),
        h('div.wl-test', run, h('div', h('b', t('test.run')), h('p', t('wl.fiveSec'))))],
      hero: h('div.wl-orbs.one', tile('snow', COLORS.ice, 't-xl o1', { live: true })),
    };
  }

  return { el, show, close, get open() { return open; } };
}
