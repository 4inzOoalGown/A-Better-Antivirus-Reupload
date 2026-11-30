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
import { h, $, fill, plural } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { button, toggle, toast, field, said } from '../ui.js';
import { checks } from './settings.js';
import { kindIcon, short } from './netshield.js';
import { PC } from '../os.js';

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
  const backB = button('Back', { icon: 'back', cls: 'sm ghost', onClick: async () => go(i - 1) });
  const nextB = button('Next', { cls: 'sm primary', onClick: async () => { await settle(STEPS[i]); go(i + 1); } });
  nextB.append(line('chev'));
  const skip = h('button.lnk.dim.wl-skip', { type: 'button', on: { click: () => close() } }, 'Skip the tour');
  const card = h('div.panel.wl-card', { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Welcome to ABA' },
    h('div.wl-top', dots, count, skip), body, h('div.wl-foot', backB, nextB));
  el.append(h('div.wl-shade'), hero, card);

  let i = 0, open = false, st = null, sn = null, prevFocus = null;
  // Setup mode: what the install left to ask (owed), and what the steps show
  // chosen for it until Next (stage). Empty owed: the tour as a tour.
  let owed = [], asked = [], stage = {};
  const asks = it => owed.includes(it);
  const topic = field('Your topic', { mono: true, max: 64, check: checks.topic, hint: 'Long and hard to guess: whoever knows it can read your alerts.' });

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
    skip.textContent = owed.length ? 'Skip for now' : 'Skip the tour';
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
    const fail = (r, what) => { if (!r.ok) toast(r.message || `Couldn't turn on ${what}.`, 'bad'); return r.ok; };
    const done = it => { owed = owed.filter(x => x !== it); };
    if (step === 'phone') done('phone');
    if (step === 'updates') done('updates');
    if (step === 'traps') {
      for (const [it, name] of [['clipboard', 'the clipboard bait'], ['miners', 'the miner trap']]) {
        if (!asks(it)) continue;
        if (stage[it] && !fail(await app.bridge.act(it, '', 'on'), name)) continue;
        done(it);
      }
    }
    if (step === 'undo' && asks('undo')) {
      if (!stage.undo || fail(await app.bridge.act('undo', '', 'on'), 'ransomware undo')) done('undo');
    }
    if (step === 'shield' && asks('netshield')) {
      let ok = true;
      if (stage.shield) for (const id of stage.lists) ok = fail(await app.bridge.act('netshield-list', id, 'on'), 'NetShield') && ok;
      if (ok) done('netshield');
    }
    if (step === 'traps' || step === 'shield' || step === 'undo') { st = await app.bridge.settings().catch(() => st); app.reload('settings', true); app.refresh(); }
  }
  // What Next does on this step: turn on what it shows chosen, or just go on.
  function nextWords() {
    if (i === STEPS.length - 1) return 'Finish';
    if (i === 0) return 'Show me around';
    const step = STEPS[i];
    const turnsOn = (step === 'traps' && ['clipboard', 'miners'].some(it => asks(it) && stage[it] && st && st[it].supported))
      || (step === 'shield' && asks('netshield') && stage.shield && stage.lists.size > 0)
      || (step === 'undo' && asks('undo') && stage.undo);
    return turnsOn ? 'Turn on and continue' : 'Next';
  }
  const setNext = () => { nextB.querySelector('span').textContent = nextWords(); };
  // A switch for what the install left: it only changes what Next turns on.
  const staged = (on, label, put) => toggle(on, label, async v => { put(v); setNext(); return true; });
  const pending = () => h('p.wl-or.wl-note', 'What’s switched on here turns on when you continue. ', h('b', 'Skip for now'), ' leaves it off.');

  const sw = (kind, name) => async on => {
    const r = await app.bridge.act(kind, '', on ? 'on' : 'off');
    if (!r.ok) toast(r.message || `Couldn't change ${name}.`, 'bad');
    st = await app.bridge.settings().catch(() => st);
    app.reload('settings', true);
    return r.ok;
  };

  function draw(anim) {
    const step = STEPS[i];
    el.dataset.step = step;
    [...dots.children].forEach((d, k) => { d.classList.toggle('done', k < i); d.classList.toggle('now', k === i); });
    count.textContent = `${i + 1} of ${STEPS.length}`;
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
      body: [h('p.wl-kick', 'A Better Antivirus'), h('h2', 'Welcome to ABA'),
        h('p.wl-text', 'Stealers go straight for your passwords, cookies and wallets. ABA plants fakes of them, baits, on a web of tripwires. When a program goes for one, ABA freezes it in ice, cuts its internet and asks you what to do (you choose how strict it is in Settings).'),
        h('div.wl-facts',
          h('div', tile('hook', COLORS.green, 't-lg', { live: true }), h('b', n ? String(n) : 'Your'), h('span', n ? plural(n, 'bait', 'baits').replace(/^\d+ /, '') + ' planted' : 'baits')),
          h('div', tile('snow', COLORS.ice, 't-lg', { live: true }), h('b', '~0.1 s'), h('span', 'to freeze it, as a rule')),
          h('div', tile('shield', COLORS.green, 't-lg', { live: true }), h('b', 'Your call'), h('span', 'kill it, or let it go')))],
    };
  }

  /* ---- 2: phone alerts ---- */
  function phone() {
    const ph = st && st.phone;
    const on = ph && ph.on;
    const setUp = button('Set up and send a test', { icon: 'bell', cls: 'sm', onClick: async () => {
      if (!topic.ok()) return;
      const r = await app.bridge.act('phone-set', '', JSON.stringify({ kind: 'ntfy', ntfy: { server: 'https://ntfy.sh', topic: topic.value, token: '' } }));
      if (said(r, 'Saved. A test is on its way to your phone.', "Couldn't set them up.")) { topic.clear(); st = await app.bridge.settings().catch(() => st); app.reload('settings', true); draw(false); }
    } });
    return {
      body: [h('p.wl-kick', 'Optional'), h('h2', 'Alerts on your phone'),
        on ? [h('p.wl-text', 'Phone alerts are on: ', h('b', ph.describe || ph.via), '. When ABA catches something, your phone hears about it within seconds.'),
          h('div.wl-done', line('check'), 'All set. Change it any time in Settings › Phone alerts.')]
          : [h('p.wl-text', PC('Away from the PC? ABA can tell your phone the moment it freezes something. The quickest way is ntfy: a free app, no account.')),
            h('ol.wl-how', h('li', h('b', '1'), 'Install ntfy on your phone (App Store or Google Play).'), h('li', h('b', '2'), 'Subscribe to this topic in it:')),
            topic.el, h('div.wl-btns', setUp, h('span.wl-or', 'Discord, Pushover or email: in Settings › Phone alerts.'))]],
      hero: h('div.wl-phone', h('div.phone', h('div.ph-notch'), h('div.ph-time', '14:02'),
        h('div.push', tile('bell', COLORS.green, 't-sm'), h('div', h('em', 'NTFY · now'), h('b', 'ABA froze a program'), h('p', 'It opened your Discord login bait. Open ABA to decide.'))),
        h('div.push.p2', tile('bell', COLORS.green, 't-sm'), h('div', h('em', 'NTFY · now'), h('b', 'Cut off its internet'), h('p', 'Nothing more can leave from it.'))))),
    };
  }

  /* ---- 3: clipper and miner traps ---- */
  function traps() {
    const rows = [];
    // (setup mode: only what the install left; what Setup was told stays as it is)
    const shows = it => st && st[it].supported && (!asked.length || asked.includes(it));
    const sw2 = (it, label, name) => asks(it) ? staged(stage[it], label, v => { stage[it] = v; }) : toggle(st[it].on, label, sw(it, name));
    if (shows('clipboard')) rows.push(h('div.wl-trap', tile('clipboard', COLORS.amber, 't-xl', { live: true }), h('div', h('b', 'Clipboard bait'), h('p', 'Clippers swap a crypto address you copied for the thief’s. ABA puts a bait address out now and then, and catches whatever swaps it.')), sw2('clipboard', 'Clipboard bait', 'the clipboard bait')));
    if (shows('miners')) rows.push(h('div.wl-trap', tile('pick', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'Miner trap'), h('p', PC('Hidden miners use your PC to make money for someone else. ABA runs a fake mining pool they walk into. Turn it off if you mine crypto on this PC yourself.'))), sw2('miners', 'Miner trap', 'the miner trap')));
    const waiting = asks('clipboard') || asks('miners');
    return {
      body: [h('p.wl-kick', 'Recommended: on'), h('h2', rows.length === 1 ? 'One more trap' : 'Two more traps'),
        rows.length ? [h('p.wl-text', 'Not every thief steals files. These catch the ones that steal money another way.'), rows, waiting ? pending() : null]
          : h('p.wl-text', 'This system has no clipboard or miner trap: the baits do all the work.')],
      hero: h('div.wl-orbs', tile('clipboard', COLORS.amber, 't-xl o1', { live: true }), tile('pick', COLORS.green, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 4: ransomware undo ---- */
  function undo() {
    const u = st.undo, mac = /Mac/.test(PC('PC'));
    const says = mac ? 'Snapshots every few hours; macOS keeps each for a day.' : `A copy every ${u.everyHours} hours, kept ${u.keepDays} days, at most ${u.capPercent}% of the disk.`;
    const sw3 = asks('undo') ? staged(stage.undo, 'Ransomware undo', v => { stage.undo = v; })
      : toggle(u.on, 'Ransomware undo', async on => { const ok = await sw('undo', 'ransomware undo')(on); draw(false); return ok; });
    return {
      body: [h('p.wl-kick', 'Recommended: on'), h('h2', 'Undo ransomware'),
        h('p.wl-text', PC('Ransomware scrambles your files before it reaches a bait. With this on, the PC keeps a copy of your disk every few hours (the kind System Restore makes), and after a catch ABA puts back the files it changed.')),
        h('div.wl-trap', tile('history', COLORS.ice, 't-xl', { live: true }), h('div', h('b', 'Keep copies of my files'), h('p', says + ' ABA never deletes copies it didn’t make.')), sw3),
        h('p.wl-or.wl-note', 'It uses some disk space: that’s why it asks. Change it any time in Settings › Undo.'), asks('undo') ? pending() : null],
      hero: h('div.wl-orbs', tile('history', COLORS.ice, 't-xl o1', { live: true }), tile('doc', COLORS.teal, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 5: NetShield ---- */
  function shield() {
    const n = st.netshield;
    const setList = id => async on => {
      const r = await app.bridge.act('netshield-list', id, on ? 'on' : 'off');
      if (!r.ok) toast(r.message || "Couldn't change it.", 'bad');
      st = await app.bridge.settings().catch(() => st); app.reload('settings', true); draw(false);
      return r.ok;
    };
    const intro = h('p.wl-text', PC('NetShield keeps every app on this PC away from sites on public block lists: malware and scams, ads and trackers, and more if you like. If ABA ever stops, your internet works as before.'));
    const kick = h('p.wl-kick', 'Recommended: malware and ads on');
    if (asks('netshield')) {
      // What the install left: chosen, not yet on.
      const words = () => !stage.shield ? 'Stays off.' : stage.lists.size ? `Blocks ${n.lists.filter(l => stage.lists.has(l.id)).map(l => short(l.label).toLowerCase()).join(', ')}.` : 'No list picked: stays off.';
      const say = h('p', words());
      const put = (id, v) => { if (v) stage.lists.add(id); else stage.lists.delete(id); say.textContent = words(); };
      const items = n.lists.map(l => { const [ic, c] = kindIcon(l.id); const li = h('li', { class: stage.lists.has(l.id) ? 'on' : '', title: l.caveat ? l.says + ' ' + l.caveat : l.says }, tile(ic, c, 't-sm'), h('span', short(l.label), l.warn ? h('small.wl-warn', l.warn) : null),
        staged(stage.lists.has(l.id), l.label, v => { put(l.id, v); li.classList.toggle('on', v); })); return li; });
      return {
        body: [kick, h('h2', 'Block bad sites'), intro,
          h('div.wl-trap', tile('netshield', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'NetShield'), say),
            staged(stage.shield, 'NetShield', v => { stage.shield = v; say.textContent = words(); })),
          h('ul.wl-lists', items), pending()],
        hero: h('div.wl-orbs', tile('netshield', COLORS.green, 't-xl o1', { live: true }), tile('megaphone', COLORS.amber, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
      };
    }
    return {
      body: [kick, h('h2', 'Block bad sites'), intro,
        h('div.wl-trap', tile('netshield', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'NetShield'), h('p', n.on ? `On: ${n.lists.filter(l => l.on).map(l => short(l.label).toLowerCase()).join(', ')}.` : 'Off.')),
          toggle(n.on, 'NetShield', async on => { const ok = await sw('netshield', 'NetShield')(on); draw(false); return ok; })),
        h('ul.wl-lists', n.lists.map(l => { const [ic, c] = kindIcon(l.id);
          return h('li', { class: l.on ? 'on' : '', title: l.says }, tile(ic, c, 't-sm'), h('span', short(l.label)), toggle(l.on, l.label, setList(l.id))); }))],
      hero: h('div.wl-orbs', tile('netshield', COLORS.green, 't-xl o1', { live: true }), tile('megaphone', COLORS.amber, 't-xl o2', { live: true }), tile('virus', COLORS.red, 't-xl o3', { live: true })),
    };
  }

  /* ---- 6: updates ---- */
  function updates() {
    const u = st && st.update;
    return {
      body: [h('p.wl-kick', 'Recommended: on'), h('h2', 'Stay up to date'),
        h('p.wl-text', 'Stealers change every week; so do the baits that catch them. ABA can install its updates by itself: only versions signed by ABA, and your baits and settings stay.'),
        u && u.updatable ? h('div.wl-trap', tile('update', COLORS.green, 't-xl', { live: true }), h('div', h('b', 'Install updates by themselves'), h('p', `You have ${u.version}${u.available ? `; ${u.latest} is ready` : ', the newest'}.`)), toggle(u.auto, 'Install updates by themselves', sw('auto-update', 'automatic updates')))
          : h('div.wl-done', line('update'), 'This is a test build: it doesn’t update itself.')],
      hero: h('div.wl-orbs.one', tile('update', COLORS.green, 't-xl o1', { live: true })),
    };
  }

  /* ---- 7: the safe test ---- */
  function test() {
    const run = h('button.play.big', { type: 'button', 'aria-label': 'Run the safe test', on: { click: () => close(() => app.runTest()) } }, line('play'));
    return {
      body: [h('p.wl-kick', 'Last step'), h('h2', 'See it work'),
        h('p.wl-text', 'A harmless fake stealer goes for one of your baits. Watch ABA catch it and freeze it, live. Nothing is harmed, and it’s let go right after.'),
        h('div.wl-test', run, h('div', h('b', 'Run the safe test'), h('p', 'About five seconds.')))],
      hero: h('div.wl-orbs.one', tile('snow', COLORS.ice, 't-xl o1', { live: true })),
    };
  }

  return { el, show, close, get open() { return open; } };
}
