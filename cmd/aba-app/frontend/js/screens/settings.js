// Settings: everything `aba configure` and the CLI's switches do, one thing
// at a time, in tabs: Protection (the knob, your own response, learning
// mode, the safe test), Traps (each trap with its own test, canary tokens,
// Recent files, a bait wallet's key), NetShield, Undo (ransomware undo: its
// copies and settings), Phone alerts, Updates, and Upkeep (the health check,
// letting go of everything, the tour, removing ABA).
//
// Secrets typed here (phone tokens, the SMTP password) go only to Act
// 'phone-set', are never shown or put back, and the fields are cleared once
// sent. Stored secrets never come back from Go at all: "Show my topic" and a
// bait wallet's key are shown by the app in a window of its own.
import { h, $, fill, ago, dayTime, plural, now } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, knob, toggle, button, toast, spinner, confirmDialog, field, segmented, tick, said } from '../ui.js';
import { createShield } from './netshield.js';
import { PC, ex, host } from '../os.js';

const DOES = { alert: ['bell', COLORS.amber], freeze: ['snow', COLORS.ice], cut: ['netoff', COLORS.red], offline: ['pc', COLORS.red] };
const VIA = { ntfy: 'ntfy', pushover: 'Pushover', discord: 'Discord', email: 'email' };
// your own response: what each action looks like
const ACT = {
  freeze: ['snow', COLORS.ice, 'Freeze it'], 'block-program': ['netoff', COLORS.red, 'Cut its internet'], kill: ['x', COLORS.red, 'Kill it'],
  get isolate() { return ['pc', COLORS.red, PC('Take the PC offline')]; }, 'disable-adapters': ['power', COLORS.amber, 'Turn off the network'],
};
const TIERS = [['warn', 'Suspicious', 'Odd, but maybe yours'], ['critical', 'Likely stealer', 'Nobody vouches for it, and it went for a bait']];
const TIER_PICK = [
  { id: 'info', label: 'Everything', icon: 'eye', color: COLORS.green, get title() { return PC('Everything this PC shows you. Quiet notes stay in History'); } },
  { id: 'warn', label: 'Suspicious and worse', icon: 'warn', color: COLORS.amber },
  { id: 'critical', label: 'Only likely stealers', icon: 'virus', color: COLORS.red },
];
const CHANNELS = [
  { id: 'ntfy', label: 'ntfy', icon: 'bell', color: COLORS.green, sub: 'Free app. No account.' },
  { id: 'discord', label: 'Discord', icon: 'discord', color: COLORS.ice, sub: 'A webhook in your server' },
  { id: 'pushover', label: 'Pushover', icon: 'phone', color: COLORS.amber, sub: 'The Pushover app' },
  { id: 'email', label: 'Email', icon: 'mail', color: COLORS.teal, sub: 'From your own mail account' },
];
const TABS = [['protection', 'Protection', 'shield'], ['traps', 'Traps', 'hook'], ['netshield', 'NetShield', 'netshield'], ['undo', 'Undo', 'history'], ['phone', 'Phone alerts', 'phone'], ['updates', 'Updates', 'update'], ['upkeep', 'Upkeep', 'wrench']];

// The page's own checks, for a quick answer (ABA checks everything again).
const isEmail = v => /^[^\s@<>()",;:]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(v);
export const checks = {
  email: v => !v ? 'Type an email address.' : isEmail(v) ? '' : 'That doesn’t look like an email address.',
  server: v => !v ? '' : /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/?$/.test(v) ? '' : 'A plain address, like https://ntfy.sh.',
  topic: v => !v ? 'Pick a topic: letters, digits, - and _.' : /^[A-Za-z0-9_-]{1,64}$/.test(v) ? (v.length < 12 ? 'Make it at least 12 characters: anyone who guesses it can read your alerts.' : '') : 'Only letters, digits, - and _ (up to 64).',
  webhook: v => /^https:\/\/(discord\.com|discordapp\.com|ptb\.discord\.com|canary\.discord\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(v) ? '' : 'Paste the whole webhook address you copied from Discord.',
  pushKey: v => /^[A-Za-z0-9]{30}$/.test(v) ? '' : '30 letters and digits.',
  host: v => /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(v) ? '' : 'A mail server’s name, like smtp.gmail.com.',
  port: v => /^\d{1,5}$/.test(v) && +v >= 1 && +v <= 65535 ? '' : 'A number from 1 to 65535.',
  plain: v => /[\r\n]/.test(v) ? 'One line only.' : '',
  wallet: v => /^(bc1[a-z0-9]{20,90}|[13][A-HJ-NP-Za-km-z1-9]{25,34}|0x[0-9a-fA-F]{40}|T[A-HJ-NP-Za-km-z1-9]{33})$/.test(v) ? '' : 'Paste a Bitcoin, Ethereum or Tron address.',
};

export function createSettings(app) {
  const el = $('#settings');
  let S = null, tab = 'protection';

  /* ---------------- the tabs ---------------- */
  const tabBtns = TABS.map(([id, label, icon]) => h('button', { type: 'button', role: 'tab', id: 'st-' + id, 'aria-controls': 'sp-' + id, data: { tab: id } }, tile(icon, COLORS.green, 't-sm'), h('span', label)));
  const tabs = h('div.s-tabs', { role: 'tablist', 'aria-label': 'Settings' }, tabBtns);
  tabBtns.forEach((b, i) => {
    b.addEventListener('click', () => show(b.dataset.tab, true));
    b.addEventListener('keydown', e => { const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (!d) return; e.preventDefault(); const vis = tabBtns.filter(x => !x.hidden); const k = vis.indexOf(b); const n = vis[(k + d + vis.length) % vis.length]; n.focus(); show(n.dataset.tab, true); });
  });
  const panes = {};
  for (const [id] of TABS) panes[id] = h('div.s-pane', { id: 'sp-' + id, role: 'tabpanel', 'aria-labelledby': 'st-' + id, data: { pane: id } });
  el.append(enter(h('div.hd', h('h1', 'Settings')), 'left', .1), enter(tabs, 'left', .16), ...Object.values(panes));
  function show(id, replay) {
    if (!panes[id]) id = 'protection';
    const changed = id !== tab; tab = id;
    for (const b of tabBtns) { const on = b.dataset.tab === id; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; }
    for (const [k, p] of Object.entries(panes)) { p.hidden = k !== id; p.inert = k !== id; }
    if (changed && replay) app.replay('settings');
    if (id === 'upkeep' && !doc.ran && S) runDoctor(false);
  }

  /* ================ Protection ================ */
  const k = knob({ big: true, onChange: id => app.setPreset(id) });
  const opts = h('div.lv-opts'), lvNote = h('p.lv-note');
  const level = enter(h('div.panel.s-level', h('div.ph', h('h3', 'When something goes for a bait')), h('div.lv', h('div.lv-knob', k.el), opts), lvNote), 'up', .2);

  // your own response, per kind of catch
  let want = null; // {warn:[], critical:[]} being edited
  const custRows = h('div.cu-rows'), custSum = h('p.cu-sum');
  const useBtn = button('Use these', { icon: 'check', cls: 'primary sm', onClick: saveResponses });
  const resetBtn = button('Undo', { cls: 'sm ghost', onClick: async () => { want = null; drawCustom(); } });
  const custom = enter(h('div.panel.s-custom', h('div.ph', h('h3', 'Your own response'), h('span.hint', 'Changing these makes the level Custom.')), custRows, h('div.cu-foot', custSum, resetBtn, useBtn)), 'up', .3);
  function drawCustom() {
    const st = S; const cur = st.responses; const w = want || { warn: [...cur.warn], critical: [...cur.critical] };
    const acts = st.actions.map(a => a.id).filter(id => ACT[id]);
    fill(custRows, TIERS.map(([t, name, sub]) => h('div.cu-row', h('div.cu-l', h('b', name), h('span', sub)),
      h('div.cu-acts', { role: 'group', 'aria-label': name }, acts.map(id => {
        const [ic, c, label] = ACT[id]; const on = w[t].includes(id); const says = (st.actions.find(a => a.id === id) || {}).says || '';
        return h('button.cu-a', { type: 'button', 'aria-pressed': on ? 'true' : 'false', class: on ? 'on' : '', title: says, data: { act: id, tier: t },
          on: { click: () => { want = { warn: [...w.warn], critical: [...w.critical] }; const l = want[t]; const i = l.indexOf(id); if (i >= 0) l.splice(i, 1); else l.push(id); want[t] = acts.filter(a => l.includes(a)); drawCustom(); } } },
        tile(ic, c, 't-sm'), h('span', label));
      })))));
    const words = l => l.length ? l.map(id => ACT[id] ? ACT[id][2].toLowerCase() : id).join(', ') : 'only tell me';
    const changed = JSON.stringify(w.warn) !== JSON.stringify(cur.warn) || JSON.stringify(w.critical) !== JSON.stringify(cur.critical);
    fill(custSum, h('b', 'Suspicious: '), words(w.warn), '. ', h('b', 'Likely stealer: '), words(w.critical), '.');
    useBtn.disabled = !changed && st.preset === 'custom'; resetBtn.hidden = !changed;
  }
  async function saveResponses() {
    const w = want || { warn: S.responses.warn, critical: S.responses.critical };
    const r = await app.bridge.act('responses', '', JSON.stringify({ warn: w.warn, critical: w.critical }));
    if (said(r, 'Your own response is set.', "Couldn't set it.")) { want = null; await app.reload('settings'); }
  }

  // learning mode
  const learn = enter(h('div.panel.s-learn'), 'right', .3);
  let learnDays = 7;
  function drawLearn() {
    const st = S;
    learn.classList.toggle('small', !st.learningMatters);
    if (!st.learningMatters) {
      fill(learn, h('div.ph', h('h3', 'Learning mode')), h('div.ln-off', tile('eye', COLORS.dim, 't-lg'),
        h('p', 'Only matters when ABA does more than tell you. At this level a suspicious program only gets an alert, so there is nothing to hold back.')));
      return;
    }
    const until = st.learning && st.learningUntil ? new Date(st.learningUntil) : null;
    const left = until ? Math.max(0, (until - now()) / 86400000) : 0;
    const days = h('b.ln-n', String(learnDays));
    const step = d => () => { learnDays = Math.max(1, Math.min(30, learnDays + d)); days.textContent = String(learnDays); minus.disabled = learnDays <= 1; plus.disabled = learnDays >= 30; };
    const minus = h('button.ln-s', { type: 'button', 'aria-label': 'One day fewer', on: { click: step(-1) } }, line('min'));
    const plus = h('button.ln-s', { type: 'button', 'aria-label': 'One day more', on: { click: step(1) } }, line('plus'));
    minus.disabled = learnDays <= 1; plus.disabled = learnDays >= 30;
    fill(learn,
      h('div.ph', h('h3', 'Learning mode'), h('span.state', { data: { on: st.learning ? '1' : '0' } }, st.learning ? 'On' : 'Off')),
      h('div.ln-top', ring(st.learning ? Math.min(1, left / 30) : 0, st.learning ? String(Math.ceil(left)) : '0', st.learning ? 'days left' : 'days'),
        h('p', st.learning ? ['For now, suspicious programs are only noted, not stopped', until ? h('span', `, until ${dayTime(until.toISOString())}.`) : '.', ' Likely stealers are still frozen.']
          : 'For a few days after you install ABA, programs you use that touch baits are noted instead of stopped. Then you pick which to trust.')),
      h('div.ln-set', h('span', st.learning ? 'From today, for' : 'Learn for'), h('div.ln-step', minus, days, plus), h('span', 'days'),
        button(st.learning ? 'Set' : 'Start', { cls: 'sm', onClick: () => setLearn(learnDays) }),
        st.learning ? button('End it now', { cls: 'sm ghost', onClick: () => setLearn(0) }) : null),
      h('button.lnk.ln-go', { type: 'button', on: { click: () => app.go('trusted') } }, 'What it noticed so far', line('chev')));
  }
  async function setLearn(n) {
    const r = await app.bridge.act('learn-days', '', String(n));
    if (said(r, n ? `Learning mode is on for ${plural(n, 'day')}.` : 'Learning mode is off.', "Couldn't change learning mode.")) app.reload('settings');
  }

  const play = h('button.play', { type: 'button', 'aria-label': 'Run the safe test', on: { click: () => app.runTest() } }, line('play'));
  const test = enter(h('div.panel.s-test', tile('snow', COLORS.ice, 't-xl', { live: true }), h('div', h('b', 'Run the safe test'), h('p', 'A harmless fake stealer goes for a bait. Watch ABA freeze it, live.')), play), 'up', .4);
  panes.protection.append(level, custom, learn, test);

  /* ================ Traps ================ */
  const traps = enter(h('div.s-traps'), 'up', .2);
  const canary = enter(h('div.panel.s-canary'), 'up', .3), recent = enter(h('div.panel.s-recent'), 'up', .36), wkey = enter(h('div.panel.s-wkey'), 'up', .42);
  panes.traps.append(traps, canary, recent, wkey);
  const sw = (kind, name) => async on => {
    const r = await app.bridge.act(kind, '', on ? 'on' : 'off');
    toast(r.message || (r.ok ? `${name} is ${on ? 'on' : 'off'}.` : `Couldn't change ${name}.`), r.ok ? 'ok' : 'bad');
    app.reload('settings'); return r.ok;
  };
  const trapTest = { clipboard: null, miners: null };
  function trapCard(icon, color, on, name, text, kind, testBtn) {
    return h('div.panel.trap', { class: on ? '' : 'off', data: { trap: kind } }, tile(icon, color, 't-lg', { live: true }), toggle(on, name, sw(kind, name)), h('b', name), h('p', text), testBtn ? h('div.tr-foot', testBtn) : null);
  }
  // A trap's own test: it says how it went right on the card.
  function trapTestButton(kind, label, warnText) {
    const out = h('span.tr-res', { role: 'status' });
    const b = button(label, { icon: 'play', cls: 'sm ghost', onClick: async () => {
      fill(out, spinner(), h('span', warnText)); out.dataset.s = 'run';
      const r = await app.bridge.act(kind);
      // (the CLI tells the whole story, step by step: the card says how it ended, the rest is on hover)
      const msg = r.message || (r.ok ? '' : "The test didn't finish.");
      out.dataset.s = r.ok ? 'ok' : 'bad'; out.title = msg;
      fill(out, line(r.ok ? 'check' : 'warn'), h('span', r.ok ? 'Caught it. The trap works.' : msg));
      app.reload('settings', true);
    } });
    return h('div.tr-t', b, out);
  }
  trapTest.clipboard = trapTestButton('clipboard-test', 'Test it', 'Hands off the mouse and keyboard for a few seconds…');
  trapTest.miners = trapTestButton('miners-test', 'Test it', 'A harmless fake miner is looking for its pool…');
  const instantTest = h('div.tr-t', button('Run the safe test', { icon: 'play', cls: 'sm ghost', onClick: () => app.runTest() }));

  // canary tokens
  const canaryEmail = field('Your email address', { placeholder: 'you@example.com', kind: 'email', max: 254, check: checks.email, onEnter: () => makeCanary() });
  async function makeCanary() {
    if (!canaryEmail.ok()) return;
    const email = canaryEmail.value;
    await confirmDialog('Make canary tokens?', ['ABA asks canarytokens.org (a free service by Thinkst) for fake keys that report where they were tried, and puts them in your baits.',
      'Your email address is shared with canarytokens.org: that’s where the reports go.'], { yes: 'Make them', icon: 'bird', color: COLORS.amber,
      doIt: async () => { const r = await app.bridge.act('canary-on', '', JSON.stringify({ email })); if (r.ok) { canaryEmail.clear(); toast(r.message || 'Canary tokens made.', 'ok'); app.reload('settings'); } return r; } });
  }
  function drawCanary() {
    const c = S.canary;
    fill(canary, h('div.ph', h('h3', 'Canary tokens'), h('span.state', { data: { on: c.on ? '1' : '0' } }, c.on ? 'On' : 'Off')),
      h('div.cn-top', tile('bird', COLORS.amber, 't-lg', { live: true }), h('p', 'Fake keys in your baits that tell on whoever uses them, from wherever they are: even after a thief got away with a copy.')),
      c.on ? [h('ul.cn-list', c.tokens.map(t => h('li', line(t.kind === 'web' ? 'globe' : 'cloud'), h('span', t.label)))),
        h('p.fine', 'Reports go to ', h('b.sel', c.email || 'you'), '. They can only be switched off at canarytokens.org: the links are in ABA’s secrets file, and are shown when ABA is removed.')]
        : [canaryEmail.el, h('div.cn-btns', button('Make canary tokens', { icon: 'bird', cls: 'sm', onClick: makeCanary }))]);
  }
  function drawRecent() {
    fill(recent, tile('eye', COLORS.teal, 't-lg', { live: true }), toggle(S.cleanRecent, 'Keep baits out of Recent files', sw('recent', 'Keeping baits out of Recent files')),
      h('b', 'Keep baits out of Recent files'), h('p', 'When a bait is opened on purpose (to check it), ' + ex.recent() + '. ABA takes it off, so the list doesn’t point at your baits.'));
  }
  const keyField = field('A bait address', { placeholder: 'bc1q… / 0x… / T…', mono: true, max: 100, check: checks.wallet, onEnter: () => showKey() });
  async function showKey() {
    if (!keyField.ok()) return;
    const r = await app.bridge.act('clipboard-key', keyField.value);
    if (r.ok) toast('ABA showed its key in a window of its own. Anyone with that key can take what’s there: don’t share it.', 'info');
    else keyField.error(r.message || "ABA couldn't show it.");
  }
  fill(wkey, h('div.ph', h('h3', 'A bait wallet’s key')), h('div.wk-top', tile('key', COLORS.amber, 't-lg', { live: true }),
    h('p', 'The clipboard bait’s addresses are real, and ABA holds their keys. Should money ever be sent to one, get it back here.')),
  keyField.el, h('div.wk-btns', button('Show its key', { icon: 'lock', cls: 'sm', onClick: showKey })), h('p.fine', 'The key is shown in a window of ABA’s own, never in this page.'));

  /* ================ NetShield (netshield.js) ================ */
  const shield = createShield(app, panes.netshield);

  /* ================ Ransomware undo ================ */
  const undoHero = enter(h('div.panel.s-undo'), 'up', .2), undoHow = enter(h('div.panel.s-udhow'), 'right', .3);
  panes.undo.append(undoHero, undoHow);
  const mac = () => host.os === 'darwin';
  function drawUndoHow() {
    fill(undoHow, h('div.ph', h('h3', 'How it works')), h('ul.ud-list',
      [['history', COLORS.ice, 'A copy every few hours', mac() ? 'macOS’s own snapshots of your disk (the kind Time Machine keeps). Each costs only what changes after it.'
        : 'Windows’ own copies of your disk (the kind System Restore makes). Each costs only what changes after it.'],
      ['shield', COLORS.green, 'After a catch', 'ABA shows which of your files the program changed and puts them back as they were before it started. The damaged ones are kept, renamed.'],
      ['lock', COLORS.green, 'Only ABA’s own', mac() ? 'ABA never deletes snapshots it didn’t make. macOS deletes every local snapshot after a day.' : 'ABA never deletes copies it didn’t make: System Restore points and other backups stay as they are.'],
      ['warn', COLORS.amber, 'What it can’t stop', 'Ransomware running as administrator can delete the copies. ABA tells you at once if its copies go.']]
        .map(([ic, c, b, p]) => h('li', tile(ic, c, 't-lg', { live: true }), h('div', h('b', b), h('p', p))))));
  }
  const EVERY = [2, 4, 8, 24].map(n => ({ id: String(n), label: n === 24 ? 'Once a day' : `${n} hours` }));
  const KEEP = [1, 3, 7].map(n => ({ id: String(n), label: n === 1 ? '1 day' : `${n} days` }));
  const CAP = [5, 10, 15, 20].map(n => ({ id: String(n), label: `${n}%` }));
  const undoSet = (kind, words) => async v => {
    const r = await app.bridge.act(kind, '', v);
    if (!said(r, words, "Couldn't change it.")) drawUndo(); else app.reload('settings', true);
  };
  const uEvery = segmented('A copy every', EVERY, '4', undoSet('undo-every', 'Changed how often a copy is taken.'), { cls: 'sm' });
  const uKeep = segmented('Keep copies for', KEEP, '3', undoSet('undo-keep', 'Changed how long copies are kept.'), { cls: 'sm' });
  const uCap = segmented('Disk space at most', CAP, '10', undoSet('undo-cap', 'Changed how much room the copies may take.'), { cls: 'sm' });
  let undoBusy = false;
  const size = n => n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + ' GB' : n >= 1 << 20 ? Math.round(n / (1 << 20)) + ' MB' : Math.max(0, Math.round(n / 1024)) + ' KB';
  async function undoSwitch(on) {
    if (on) {
      undoBusy = true; drawUndo();
      const r = await app.bridge.act('undo', '', 'on');
      undoBusy = false; said(r, 'Ransomware undo is on: the first copy is taken.', "Couldn't turn it on."); app.reload('settings'); return r.ok;
    }
    const r = await confirmDialog('Turn ransomware undo off?', ['ABA stops taking copies. The ones it has are left to age out, so files can still be put back from them meanwhile.',
      mac() ? 'Snapshots ABA didn’t make stay as they are.' : 'System Restore points and other programs’ copies stay as they are.'], { yes: 'Turn it off', icon: 'history', color: COLORS.amber,
      doIt: async () => { const r2 = await app.bridge.act('undo', '', 'off'); if (r2.ok) toast(r2.message || 'Ransomware undo is off.', 'ok'); return r2; } });
    app.reload('settings'); return !!r;
  }
  async function undoNow() {
    undoBusy = true; drawUndo();
    const r = await app.bridge.act('undo-now');
    undoBusy = false; said(r, 'Copy taken.', "Couldn't take a copy."); app.reload('settings');
  }
  function drawUndo() {
    const u = S.undo;
    const disk = (u.disks || [])[0];
    const when = t => t ? dayTime(t) : '';
    const n = u.on ? u.copies : 0;
    let line1 = u.copies > 0 ? `Off. ABA’s ${plural(u.copies, 'copy is', 'copies are')} left to age out.` : 'Off. Turn it on to keep copies of your disk, so ABA can put your files back after ransomware.';
    if (u.on && u.copies === 0) line1 = 'On. The first copy is being taken.';
    else if (u.on) line1 = `The newest copy is from ${when(u.newest)}${u.copies > 1 ? `, the oldest from ${when(u.oldest)}` : ''}.` + (u.held ? ` ${plural(u.held, 'copy is', 'copies are')} kept longer for a catch.` : '');
    let line2 = '';
    if (disk && disk.total) line2 = disk.known ? `All shadow copies take ${size(disk.used)}${disk.max > 0 ? ' of at most ' + size(disk.max) : ''}; ${size(disk.free)} of ${size(disk.total)} free.` : `${size(disk.free)} of ${size(disk.total)} free on this disk.`;
    uEvery.set(String(u.everyHours)); uKeep.set(String(u.keepDays)); uCap.set(String(u.capPercent));
    fill(undoHero,
      h('div.ud-top2', tile('history', u.on ? COLORS.ice : COLORS.dim, 't-xl', { live: true }), h('div', h('h3', 'Ransomware undo'),
        h('b.ud-big', u.on ? String(n) : 'Off'), h('span.state', { data: { on: u.on && !u.problem ? '1' : '0' } }, !u.on ? 'Off' : u.problem ? 'Needs a look' : plural(n, 'copy', 'copies')))),
      h('p.ud-line', line1), line2 ? h('p.ud-disk', line2) : null,
      u.on && u.notes ? u.notes.map(n => h('p.ud-disk', n + '.')) : null,
      u.on && u.problem ? h('p.sp-problem', { role: 'alert' }, u.problem.replace(/^./, c => c.toUpperCase()).replace(/([^.])$/, '$1.')) : u.on && u.warn ? h('p.sp-problem', u.warn.replace(/^./, c => c.toUpperCase()).replace(/([^.])$/, '$1.')) : null,
      u.on ? h('div.ud-sets', h('div.ud-set', h('h4', 'A copy every'), uEvery.el),
        mac() ? h('div.ud-set', h('h4', 'Keep copies for'), h('p.fine', 'A day: macOS deletes local snapshots after that.')) : h('div.ud-set', h('h4', 'Keep copies for'), uKeep.el),
        mac() ? null : h('div.ud-set', h('h4', 'Disk space at most'), uCap.el)) : null,
      undoBusy ? h('div.ud-prog', spinner(), h('span', 'Taking a copy of your disk…')) : u.on ? h('div.ud-acts', button('Take a copy now', { icon: 'history', cls: 'sm', onClick: undoNow })) : null,
      h('div.ud-auto', toggle(u.on, 'Ransomware undo', undoSwitch), h('div', h('b', 'Keep copies of my files'), h('p', u.on ? (mac() ? 'Snapshots every few hours; macOS keeps each for a day.' : `Every ${u.everyHours} hours, kept ${u.keepDays === 1 ? 'a day' : u.keepDays + ' days'}, at most ${u.capPercent}% of the disk.`)
        : 'Uses some disk space. Off until you turn it on.'))));
  }
  drawUndoHow();

  /* ================ Phone alerts ================ */
  let via = '';
  const f = {
    server: field('Server', { placeholder: 'https://ntfy.sh', value: 'https://ntfy.sh', max: 200, check: checks.server }),
    topic: field('Topic', { placeholder: 'aba-' + 'k3m9…', mono: true, max: 64, check: checks.topic, hint: 'Subscribe to it in the ntfy app. Long and hard to guess: it works like a password.' }),
    token: field('Access token (if your server needs one)', { secret: true, max: 200, placeholder: '' }),
    webhook: field('Webhook address', { secret: true, max: 300, placeholder: 'Paste the address you copied from Discord', hint: 'Discord: Server settings › Integrations › Webhooks › Copy URL.' }),
    appToken: field('Application token', { secret: true, max: 30 }),
    userKey: field('User key', { secret: true, max: 30 }),
    host: field('Mail server (SMTP)', { placeholder: 'smtp.gmail.com', max: 253, check: checks.host }),
    port: field('Port', { value: '587', kind: 'number', max: 5, check: checks.port }),
    user: field('User name', { placeholder: 'you@example.com', max: 254, check: checks.plain }),
    pass: field('Password (an app password)', { secret: true, max: 200 }),
    from: field('From (optional)', { placeholder: 'same as the user name', kind: 'email', max: 254, check: v => v ? checks.email(v) : '' }),
    to: field('Send to', { placeholder: 'you@example.com', kind: 'email', max: 254, check: checks.email }),
  };
  const SECRET = ['token', 'webhook', 'appToken', 'userKey', 'pass'];
  for (const k2 of SECRET) f[k2].input.dataset.secret = '1';
  const tls = segmented('Security', [{ id: 'starttls', label: 'STARTTLS (587)' }, { id: 'tls', label: 'TLS from the start (465)' }], 'starttls', v => { if (!f.port.dirty) f.port.value = v === 'tls' ? '465' : '587'; }, { cls: 'sm' });
  const chan = segmented('How alerts reach your phone', CHANNELS.map(c => ({ ...c })), '', v => { via = v; drawForm(); preview(); }, { cls: 'chan' });
  for (const b of chan.buttons) { const c = CHANNELS.find(x => x.id === b.dataset.v); b.querySelector(':scope > span:not(.tile)').append(h('small', c.sub)); b.querySelector('.tile').classList.replace('t-sm', 't-lg'); }
  const tier = segmented('Which alerts reach your phone', TIER_PICK, 'warn', async v => {
    if (!S || !S.phone.on || v === S.phone.minTier) return;
    const r = await app.bridge.act('phone-tier', '', v);
    if (!said(r, 'Changed which alerts reach your phone.', "Couldn't change it.")) tier.set(S.phone.minTier); else app.reload('settings', true);
  }, { cls: 'tier' });
  const formBox = h('div.pf-form'), pfStatus = h('div.pf-status', { role: 'status' });
  const saveBtn = button('Save and send a test', { icon: 'bell', cls: 'primary sm', onClick: savePhone });
  const offBtn = button('Turn phone alerts off', { cls: 'sm ghost', onClick: phoneOff });
  const weeklyBox = h('div.pf-weekly');
  const pform = enter(h('div.panel.s-pform', h('div.ph', h('h3', 'How alerts reach your phone'), h('span.hint', 'Pick one. Nothing is sent until you save.')), chan.el, formBox,
    h('div.pf-tier', h('h4', 'Which alerts reach your phone'), tier.el), weeklyBox, h('div.pf-foot', pfStatus, offBtn, saveBtn)), 'up', .2);
  const phonePanel = enter(h('div.panel.s-phone'), 'right', .3);
  panes.phone.append(pform, phonePanel);
  const row = (...kids) => h('div.pf-row', kids);
  function drawForm() {
    const ph = S ? S.phone : { on: false };
    const same = ph.on && ph.via === via;
    const keep = t => same ? `${t} (leave it empty to keep the one you have)` : t;
    f.token.input.placeholder = same && ph.ntfy && ph.ntfy.hasToken ? 'Leave empty to keep the one you have' : 'Leave empty if it has none';
    f.webhook.input.placeholder = same ? 'Leave empty to keep the one you have' : 'Paste the address you copied from Discord';
    f.appToken.input.placeholder = f.userKey.input.placeholder = same ? 'Leave empty to keep the one you have' : '30 letters and digits';
    f.pass.input.placeholder = same && ph.email && ph.email.hasPassword ? 'Leave empty to keep the one you have' : '';
    f.topic.input.placeholder = same ? 'Leave empty to keep your topic' : 'aba-…';
    const kids = {
      ntfy: [row(f.server.el, f.topic.el), row(f.token.el), same ? h('p.pf-note', line('lock'), 'Your topic is hidden here. ', h('button.lnk', { type: 'button', on: { click: reveal } }, 'Show my topic'), ' opens it in a window of ABA’s own.') : null],
      discord: [row(f.webhook.el), h('p.pf-note', line('lock'), keep('The address is a secret: anyone with it can post to your channel.'))],
      pushover: [row(f.appToken.el, f.userKey.el), h('p.pf-note', line('lock'), keep('From pushover.net: your user key, and the token of an application you create there.'))],
      email: [row(f.host.el, f.port.el, h('div.fl', h('span.fl-l', 'Security'), tls.el)), row(f.user.el, f.pass.el), row(f.from.el, f.to.el)],
    }[via] || [h('div.pf-pick', line('chev'), 'Pick one of the four.')];
    fill(formBox, kids);
    saveBtn.disabled = !via;
  }
  async function reveal() {
    const r = await app.bridge.act('phone-reveal');
    toast(r.ok ? 'ABA showed your topic in a window of its own.' : r.message || "Couldn't show it.", r.ok ? 'info' : 'bad');
  }
  function phoneJSON() {
    const ph = S.phone, same = ph.on && ph.via === via;
    const out = { kind: via, minTier: tier.value || 'warn' };
    const need = (fl, t) => { if (fl.value || same) return true; return fl.error(t); };
    if (via === 'ntfy') {
      if (!f.server.ok()) return null;
      if (f.topic.value || !same) { if (!f.topic.ok()) return null; }
      out.ntfy = { server: f.server.value || 'https://ntfy.sh', topic: f.topic.value, token: f.token.value };
    } else if (via === 'discord') {
      if (!need(f.webhook, 'Paste the webhook address.')) return null;
      if (f.webhook.value && !f.webhook.error(checks.webhook(f.webhook.value))) return null;
      out.discord = { webhookUrl: f.webhook.value };
    } else if (via === 'pushover') {
      if (!need(f.appToken, 'Paste the application token.') || !need(f.userKey, 'Paste your user key.')) return null;
      if (f.appToken.value && !f.appToken.error(checks.pushKey(f.appToken.value))) return null;
      if (f.userKey.value && !f.userKey.error(checks.pushKey(f.userKey.value))) return null;
      out.pushover = { appToken: f.appToken.value, userKey: f.userKey.value };
    } else if (via === 'email') {
      for (const fl of [f.host, f.port, f.user, f.from, f.to]) if (!fl.ok()) return null;
      out.email = { host: f.host.value, port: +f.port.value, implicitTls: tls.value === 'tls', username: f.user.value, password: f.pass.value, from: f.from.value, to: f.to.value };
    } else return null;
    return out;
  }
  function clearSecrets() { for (const k2 of SECRET) f[k2].clear(); }
  async function savePhone() {
    const j = phoneJSON(); if (!j) return;
    status('run', 'Saving, then sending a test…');
    const r = await app.bridge.act('phone-set', '', JSON.stringify(j));
    clearSecrets(); f.topic.clear(); // sent (or refused): never kept in the page (the topic is stored masked: "Show my topic")
    if (!r.ok) { status('bad', r.message || "Couldn't save them."); return; }
    const d = r.details || {};
    if (d.testError) status('warn', r.message || `Saved, but the test didn't arrive: ${d.testError}`);
    else status('ok', d.tested ? 'Saved. A test is on its way: check your phone.' : r.message || 'Saved.');
    for (const k2 of ['host', 'port', 'user', 'from', 'to']) f[k2].value = f[k2].value; // (no longer "typed over")
    app.reload('settings', true);
  }
  async function phoneOff() {
    await confirmDialog('Turn phone alerts off?', PC('Alerts still show on this PC. You can set them up again any time.'), { yes: 'Turn them off', icon: 'bell', color: COLORS.amber,
      doIt: async () => { const r = await app.bridge.act('phone-off'); if (r.ok) { status('', ''); toast(r.message || 'Phone alerts are off.', 'ok'); app.reload('settings', true); } return r; } });
  }
  function status(s, t) { pfStatus.dataset.s = s; pfStatus.title = t || ''; fill(pfStatus, s === 'run' ? spinner() : s ? line(s === 'ok' ? 'check' : 'warn') : null, t ? h('span', t) : null); }
  // the phone on the right shows what an alert will look like
  function preview() {
    const ph = S.phone; const on = ph.on; const v = via || ph.via || 'ntfy';
    const app_ = { ntfy: ['ntfy', 'bell'], discord: ['Discord', 'discord'], pushover: ['Pushover', 'phone'], email: ['Mail', 'mail'] }[v] || ['ntfy', 'bell'];
    const tierWords = { info: PC('Everything ABA shows on this PC'), warn: 'Suspicious programs and likely stealers', critical: 'Only likely stealers' }[ph.minTier] || '';
    fill(phonePanel,
      h('div.ph', h('h3', 'Phone alerts'), h('span.state', { data: { on: on ? '1' : '0' } }, on ? `On, by ${VIA[ph.via] || ph.via}` : 'Not set up')),
      h('div.phone', { class: on ? '' : 'off' }, h('div.ph-notch'), h('div.ph-time', '14:02'), h('div.ph-date', 'Friday, November 27'),
        h('div.push', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'), h('div', h('em', app_[0].toUpperCase() + ' · now'), h('b', 'ABA froze a program'), h('p', 'NitroGen-Free.exe opened your Discord login bait. Open ABA to decide.'))),
        on ? h('div.push.p2', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'), h('div', h('em', app_[0].toUpperCase() + ' · 2 min ago'), h('b', 'ABA test'), h('p', 'If you can read this, phone alerts work.'))) : null),
      on && ph.problem ? h('p.sp-problem', { role: 'alert' }, 'Not sent: ' + ph.problem.replace(/^alerts aren.t sent: /, '').replace(/([^.])$/, '$1.') + ' Change it on the left and save.') : null,
      h('div.sp-foot', h('div', h('b', on ? (ph.describe || VIA[ph.via]) : 'Nothing is sent yet.'), on ? h('span', tierWords) : h('span', 'Pick a way on the left and save.')),
        on ? button('Send a test', { icon: 'bell', cls: 'sm', onClick: async () => { const r = await app.bridge.act('phone-test'); toast(r.message || (r.ok ? 'Sent. Check your phone.' : "Couldn't send it."), r.ok ? 'ok' : 'bad'); } }) : null));
    fill(weeklyBox, weeklyRow(ph));
    if (on && ph.weekly) $('.phone', phonePanel).append(h('div.push.p3', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'),
      h('div', h('em', app_[0].toUpperCase() + ' · Sunday 18:00'), h('b', 'ABA weekly summary'), h('p', 'All quiet this week: every bait armed, 0 catches.'))));
  }
  // The weekly summary (Act weekly-summary): off unless switched on, and only with phone alerts.
  function weeklyRow(ph) {
    const sw = toggle(!!(ph.on && ph.weekly), 'Weekly summary on your phone', ph.on ? async v => {
      const r = await app.bridge.act('weekly-summary', '', v ? 'on' : 'off');
      if (!said(r, v ? 'Your phone gets a short summary once a week.' : 'No weekly summary.', "Couldn't change it.")) return false;
      app.reload('settings', true); return true;
    } : null);
    return h('div.sp-weekly', { class: ph.on ? '' : 'off' }, tile('pulse', COLORS.teal, 't-sm'),
      h('div', h('b', 'Weekly summary'), h('span', ph.on ? 'Once a week, on Sunday evening: baits armed, catches, what NetShield blocked. Counts only: never a file, a program or a site. It comes whichever alerts you picked.' : 'Set up phone alerts first.')), sw);
  }

  /* ================ Updates ================ */
  let updBusy = false, progress = [];
  const updHero = enter(h('div.panel.s-uhero'), 'up', .2), updHow = enter(h('div.panel.s-uhow'), 'right', .3);
  panes.updates.append(updHero, updHow);
  fill(updHow, h('div.ph', h('h3', 'How updates work')), h('ul.uh-list',
    [['lock', COLORS.green, 'Only if signed by ABA', 'Each new version is checked against ABA’s own signature before anything runs. One that fails is thrown away.'],
      ['hook', COLORS.green, 'Your baits and settings stay', 'Only ABA’s program files are replaced.'],
      ['pulse', COLORS.ice, 'A pause of a few seconds', 'The service restarts once; your baits are watched again right after.'],
      ['update', COLORS.teal, 'It looks by itself', 'Check now looks right away.']].map(([ic, c, b, p]) => h('li', tile(ic, c, 't-lg', { live: true }), h('div', h('b', b), h('p', p))))));
  const STEPS = ['Check', 'Download', 'Verify', 'Install', 'Restart'];
  function drawUpdates() {
    const u = S.update;
    const verWord = !u.updatable ? 'A test build' : u.available ? `${u.latest} is ready` : 'The newest';
    const stepAt = !updBusy ? (u.available ? 0 : -1) : Math.min(4, progress.length + 1);
    fill(updHero,
      h('div.uh-top', tile('update', COLORS.green, 't-xl', { live: true }), h('div', h('h3', PC('This PC runs')), h('b.uh-ver', u.version), h('span.state', { data: { on: u.available ? '0' : '1' } }, verWord))),
      h('p.uh-line', !u.updatable ? `This is a test build (${u.version}). It doesn't update itself.` : u.available ? `${u.latest} is out. Your baits and settings stay as they are.` : `Checked ${u.lastCheck ? ago(u.lastCheck) : 'not yet'}${u.lastResult ? ': ' + u.lastResult : ''}.`),
      u.updatable ? h('ol.uh-track', { data: { busy: updBusy ? '1' : '0' } }, STEPS.map((t, i) => h('li', { class: i < stepAt ? 'done' : i === stepAt && updBusy ? 'now' : '' }, h('i'), h('span', t)))) : null,
      updBusy ? h('div.s-prog', spinner(), h('span', progress.length ? progress[progress.length - 1] : 'Working…'))
        : u.updatable ? h('div.s-ubtns', button('Check now', { icon: 'refresh', cls: 'sm', onClick: check }), u.available ? button(`Install ${u.latest}`, { icon: 'save', cls: 'sm ice', onClick: install }) : null) : null,
      u.updatable ? h('div.uh-auto', toggle(u.auto, 'Updates install themselves', sw('auto-update', 'Automatic updates')), h('div', h('b', 'Install updates by themselves'), h('p', u.auto ? 'New versions go in as soon as they’re out.' : 'ABA tells you, and waits for you to install.'))) : null,
      u.updatable ? h('div.uh-auto.uh-beta', toggle(!!u.beta, 'Get new versions early (beta)', setChannel), h('div', h('b', 'Get new versions early (beta)'), h('p', u.beta ? 'You get betas a few days before everyone else, signed and checked like every release. When the release is out, you move to it.' : 'Releases only. Turn this on to try new versions a few days before everyone else.'))) : null);
  }
  async function setChannel(on) {
    const r = await app.bridge.act('update-channel', '', on ? 'beta' : 'stable');
    toast(r.message || (r.ok ? (on ? 'Betas on.' : 'Releases only.') : "Couldn't change the update channel."), r.ok ? 'ok' : 'bad');
    app.reload('settings'); return r.ok;
  }
  async function check() {
    const r = await app.bridge.act('update-check');
    toast(r.message || (r.ok ? 'Checked.' : "Couldn't check."), r.ok ? 'ok' : 'bad'); app.reload('settings');
  }
  async function install() {
    updBusy = true; progress = []; drawUpdates();
    const stop = app.watchProgress(evs => { progress = evs.filter(e => e.event === 'step').map(e => e.text); if (S) drawUpdates(); });
    const r = await app.bridge.act('update');
    stop(); updBusy = false; progress = [];
    toast(r.message || (r.ok ? 'Updated.' : "The update didn't finish."), r.ok ? 'ok' : 'bad'); app.reload('settings');
  }

  /* ================ Upkeep ================ */
  const doc = { ran: false, busy: false, checks: [], fixed: [] };
  const docPanel = enter(h('div.panel.s-doctor'), 'up', .2);
  const relPanel = enter(h('div.panel.s-release'), 'right', .28), tourPanel = enter(h('div.panel.s-tour'), 'right', .36);
  const danger = enter(h('div.panel.s-danger'), 'up', .44);
  panes.upkeep.append(docPanel, relPanel, tourPanel, danger);
  const LV = { ok: ['check', 'ok'], note: ['eye', 'note'], warning: ['warn', 'warn'], problem: ['warn', 'bad'] };
  function drawDoctor() {
    const bad = doc.checks.filter(c => c.level === 'warning' || c.level === 'problem');
    const sum = doc.busy ? 'Checking the service, ' + ex.watching() + ', and every bait…' : !doc.ran ? 'Looks at the service, ' + ex.watching() + ' and every bait, the way `aba doctor` does.'
      : bad.length ? `${plural(bad.length, 'thing needs', 'things need')} a look.` : 'Everything looks right.';
    fill(docPanel,
      h('div.ph', h('h3', 'Health check'), doc.ran && !doc.busy ? h('span.state', { data: { on: bad.length ? '0' : '1' } }, bad.length ? `${bad.length} to fix` : 'All good') : null),
      h('div.dc-top', tile('pulse', bad.length ? COLORS.amber : COLORS.green, 't-lg', { live: true }), h('div', h('b', sum)),
        h('div.dc-btns', button(doc.ran ? 'Check again' : 'Check everything', { icon: 'refresh', cls: 'sm', onClick: () => runDoctor(false) }),
          bad.length && !doc.busy ? button('Fix it', { icon: 'wrench', cls: 'sm primary', onClick: () => runDoctor(true) }) : null)),
      doc.fixed.length ? h('ul.dc-fixed', doc.fixed.map(t => h('li', line('check'), h('span', t)))) : null,
      doc.busy ? h('div.dc-wait', spinner()) : h('ul.dc-list', doc.checks.map(c => {
        const [ic, s] = LV[c.level] || LV.note;
        return h('li', { data: { s } }, line(ic), h('div', h('b', c.name), h('span', c.detail || ''), c.fix ? h('em', c.fix) : null));
      })));
  }
  async function runDoctor(fix) {
    if (doc.busy) return; doc.busy = true; doc.ran = true; if (!fix) doc.fixed = []; drawDoctor();
    const r = await app.bridge.act(fix ? 'doctor-fix' : 'doctor');
    doc.busy = false;
    const d = r.details || {};
    doc.checks = Array.isArray(d.checks) ? d.checks : []; doc.fixed = Array.isArray(d.fixed) ? d.fixed : doc.fixed;
    if (!r.ok && !doc.checks.length) toast(r.message || "The health check didn't finish.", 'bad');
    else if (fix) toast(r.message || 'Done.', r.ok ? 'ok' : 'bad');
    drawDoctor(); if (fix) { app.reload('settings', true); app.reload('baits', true); }
  }
  fill(relPanel, h('div.ph', h('h3', 'Let go of everything')), h('div.rl-top', tile('unlock', COLORS.ice, 't-lg', { live: true }),
    h('p', PC('Reconnects this PC, unfreezes every program ABA is holding and gives back their internet. For when something you need was caught and you know it’s fine.'))),
  h('div.rl-btns', button('Let go of everything', { icon: 'unlock', cls: 'sm', onClick: () => confirmDialog('Let go of everything?',
    [PC('Every frozen program runs again, every program ABA cut off gets its internet back, and this PC is reconnected.'), 'Nothing is trusted from now on: if one goes for a bait again, ABA catches it again.'],
    { yes: 'Let go of everything', icon: 'unlock', color: COLORS.ice, doIt: async () => { const r = await app.bridge.act('release'); if (r.ok) { toast(r.message || 'Everything is let go.', 'ok'); app.reload('settings'); } return r; } }) })));
  drawTour();
  const purge = tick(false, 'Also delete the alert history');
  fill(danger, h('div.dz-l', tile('power', COLORS.red, 't-lg'), h('div', h('h3', 'Danger zone'), h('b', PC('Remove ABA from this PC')),
    h('p', 'Takes away the baits ABA planted, the service, the traps and this app. Nothing watches for stealers after that.'))),
  h('div.dz-r', h('label.dz-p', purge, h('span', 'Also delete the alert history')), button('Remove ABA…', { icon: 'trash', cls: 'kill sm', onClick: uninstall })));
  async function uninstall() {
    const all = purge.getAttribute('aria-checked') === 'true';
    const r = await confirmDialog(PC('Remove ABA from this PC?'), ['Every bait is taken away and nothing watches for stealers any more.', all ? 'The alert history and the evidence ABA kept are deleted too.' : 'Your alert history is kept.',
      'This window closes once it’s done.'], { yes: 'Remove ABA', danger: true, icon: 'power', color: COLORS.red, doIt: () => app.bridge.act('uninstall', '', all ? 'purge' : '') });
    if (r && r !== true) app.goodbye(r.message || 'ABA is removed.');
  }

  /* ---------------- drawing ---------------- */
  let last = '';
  function update(st) {
    if (!st) return;
    const key = JSON.stringify(st); if (key === last) return; last = key; S = st;
    // protection
    k.set(st.preset);
    fill(opts, st.presets.map(p => h('button', { type: 'button', class: p.id === st.preset ? 'on' : '', 'aria-pressed': String(p.id === st.preset), data: { preset: p.id }, on: { click: () => k.pick(p.id) } },
      h('b', p.name), h('div.seq', p.does.filter(d => DOES[d]).map(d => tile(DOES[d][0], DOES[d][1], 't-sm'))), h('p', p.says))));
    lvNote.hidden = st.preset !== 'custom';
    lvNote.textContent = st.preset === 'custom' ? 'Right now it is your own response (below). Pick a level to go back to one of these.' : '';
    custom.classList.toggle('cur', st.preset === 'custom');
    drawCustom(); drawLearn();
    // traps
    const cards = [trapCard('snow', COLORS.ice, st.instant, 'Instant freeze', 'Stops it about 0.1 s after it opens a bait.', 'instant', instantTest)];
    if (st.clipboard.supported) cards.push(trapCard('clipboard', COLORS.amber, st.clipboard.on, 'Clipboard bait', 'Catches programs that swap a crypto address you copied.', 'clipboard', trapTest.clipboard));
    if (st.miners.supported) cards.push(trapCard('pick', COLORS.green, st.miners.on, 'Miner trap', 'A fake mining pool that hidden miners walk into.', 'miners', trapTest.miners));
    cards.push(trapCard('tape', COLORS.teal, st.recorder, 'Flight recorder', 'Remembers what a program did before it was caught.', 'recorder', null));
    traps.dataset.n = cards.length; fill(traps, cards);
    wkey.hidden = !st.clipboard.supported;
    drawCanary(); drawRecent();
    // NetShield (its tab only where it works)
    const ns = st.netshield;
    const nsTab = tabBtns.find(b => b.dataset.tab === 'netshield');
    nsTab.hidden = !(ns && ns.supported);
    if (ns && ns.supported) shield.update(ns); else if (tab === 'netshield') show('protection');
    // ransomware undo (its tab only where it works)
    const uTab = tabBtns.find(b => b.dataset.tab === 'undo');
    uTab.hidden = !(st.undo && st.undo.supported);
    if (st.undo && st.undo.supported) { drawUndoHow(); drawUndo(); } else if (tab === 'undo') show('protection');
    // phone
    const ph = st.phone;
    if (!via || (ph.on && !document.activeElement.closest('.s-pform'))) { via = ph.on ? ph.via : via; chan.set(via); }
    tier.set(ph.minTier || 'warn');
    if (ph.on && ph.via === 'ntfy' && ph.ntfy) f.server.sync(ph.ntfy.server);
    if (ph.on && ph.via === 'email' && ph.email) { const e = ph.email; f.host.sync(e.host); f.port.sync(String(e.port)); f.user.sync(e.username); f.from.sync(e.from); f.to.sync(e.to); if (!f.port.dirty) tls.set(e.implicitTls ? 'tls' : 'starttls'); }
    offBtn.hidden = !ph.on;
    drawForm(); preview();
    // updates
    drawUpdates();
    if (tab === 'upkeep') drawDoctor();
  }
  drawDoctor();
  show('protection');

  // The welcome tour: "Finish setting up" while it still has what the install left to ask.
  function drawTour() {
    const left = app.tourLeft().length > 0;
    fill(tourPanel, h('div.ph', h('h3', left ? 'Finish setting up' : 'Welcome tour')), h('div.rl-top', tile('star', COLORS.green, 't-lg', { live: true }),
      h('p', left ? 'Setup left phone alerts, the extra traps, ransomware undo and NetShield for you to choose. The welcome tour asks, with the recommended choices ready, and ends with the safe test.'
        : 'The short tour from the first time ABA opened: what it does, phone alerts, the traps, updates and the safe test.')),
    h('div.rl-btns', button(left ? 'Finish setting up' : 'Show it again', { icon: 'play', cls: 'sm', onClick: () => app.openWelcome() })));
  }
  return {
    el, update,
    tab: (id, replay = false) => show(id, replay),
    get current() { return tab; },
    tourChanged: () => drawTour(),
    setTestRunning(v) { play.disabled = v; play.classList.toggle('busy', v); },
  };
}

// A ring that fills: days of learning left.
function ring(frac, big, small) {
  const NS = 'http://www.w3.org/2000/svg'; const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 80 80');
  for (const [cls, len] of [['r0', null], ['r1', frac]]) { const c = document.createElementNS(NS, 'circle'); c.setAttribute('cx', 40); c.setAttribute('cy', 40); c.setAttribute('r', 33); c.setAttribute('class', cls); if (len !== null) { c.setAttribute('pathLength', 100); c.setAttribute('stroke-dasharray', `${Math.round(len * 100)} 100`); } svg.append(c); }
  return h('div.ln-ring', svg, h('b', big), h('span', small));
}
