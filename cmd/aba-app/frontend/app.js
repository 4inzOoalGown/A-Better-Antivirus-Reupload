// ABA desktop app: the page's entry. It wires the bridge (Go), the screens
// and the 3D scene together.
//
// Rules for everything here and under js/: nothing that parses markup is
// ever given data (text goes in as text nodes, elements are made one by
// one); there are no inline scripts, handlers or styles (the page's CSP
// allows scripts, styles and fonts from the app itself only); nothing is
// fetched (no network at all); links never navigate. The Go side is reached
// only through the bound API methods.
import { $, $$, h, fill, clamp, sleep, setNow } from './js/dom.js';
import { bridge, win } from './js/bridge.js';
import * as gfx from './js/gfx.js';
import { icon3, setIcon, COLORS } from './js/icons.js';
import { glyph } from './js/glyphs.js';
import { toast, spinner, words } from './js/ui.js';
import { t, tx, has, goT, setLanguage, language } from './js/i18n.js';
import { violations, diag, selftest } from './js/selftest.js';
import { createLocked } from './js/screens/locked.js';
import { setOS } from './js/os.js';
import { setTheme, isLight, onTheme } from './js/theme.js';

window.__abaStarted = true;
const dev = window.__abaDev || null;
const SCREENS = ['home', 'caught', 'report', 'history', 'baits', 'catalog', 'trusted', 'settings'];
const TONE = { protected: 'ok', frozen: 'ice', isolated: 'ice', attention: 'warn', stopped: 'bad' };

/* ---------------- the window: one design size, scaled to fit ---------------- */
const root = document.documentElement, frame = $('#window');
let scene = null; const frameHooks = [];
// Text size (Settings › Display, Ctrl and + / − / 0): everything is drawn bigger, and below a
// design width the screens stack in one scrolling column (body.narrow) instead of shrinking.
let zoom = 1;
function layout() {
  const W = innerWidth, H = innerHeight; if (!W || !H) return;
  const k = clamp(Math.min(W / 1440, H / 900), .5, 1.35) * zoom;
  document.body.classList.toggle('narrow', W / k < 1240 || H / k < 760);
  frame.style.width = (W / k) + 'px'; frame.style.height = (H / k) + 'px'; frame.style.transform = k === 1 ? '' : `scale(${k})`;
  root.style.setProperty('--k', k);
  // (development: a tall page for whole-report pictures keeps the scene at its window size)
  const sh = dev && dev.stageH ? Math.min(dev.stageH, H / k - 44) : H / k - 44;
  if (dev && dev.stageH) $('#gl').style.height = sh + 'px';
  if (scene) scene.resize(W / k - 88, sh, k);
}
addEventListener('resize', layout); layout();
function setZoom(pct) { const z = clamp((Number(pct) || 100) / 100, 1, 2); if (z === zoom) return; zoom = z; layout(); if (scene) scene.invalidate(); }
const ZOOMS = [100, 125, 150, 175, 200];
addEventListener('keydown', e => {
  if (!(e.ctrlKey || e.metaKey) || e.altKey || !S.prefs || document.body.dataset.mode !== 'full' && document.body.dataset.mode !== 'locked') return;
  const now = ZOOMS.indexOf(S.prefs.zoom) < 0 ? 0 : ZOOMS.indexOf(S.prefs.zoom);
  const to = e.key === '+' || e.key === '=' ? Math.min(ZOOMS.length - 1, now + 1) : e.key === '-' || e.key === '_' ? Math.max(0, now - 1) : e.key === '0' ? 0 : -1;
  if (to < 0) return;
  e.preventDefault();
  if (ZOOMS[to] !== S.prefs.zoom) app.setPrefs({ zoom: ZOOMS[to] });
});
$('#wMin').addEventListener('click', () => win.minimise());
$('#wMax').addEventListener('click', () => win.toggleMax());
$('#wClose').addEventListener('click', () => win.quit());
// Nothing in the page is a link, and nothing dropped or dragged goes anywhere.
addEventListener('dragover', e => e.preventDefault()); addEventListener('drop', e => e.preventDefault());

/* ---------------- state ---------------- */
const S = { info: null, snap: null, screen: '', alert: null, alertId: '', testing: false, presented: new Set(), sceneCatch: '' };
const screens = {};
const app = {
  bridge, go, openAlert, runTest, setPreset, answer, reload, watchProgress, replay, goodbye,
  refresh: () => loadSnap(), refreshAlert: id => loadAlert(id),
  openWelcome: () => screens.welcome && screens.welcome.show(),
  // Settings › Display: the look now, whether it's kept, and a change (theme and text size at once;
  // another language reloads the window, back on the same tab).
  prefs: () => ({ ...S.prefs }),
  prefsSaved: () => S.prefsSaved !== false,
  setPrefs: async change => {
    const p = { ...S.prefs, ...change };
    const r = await bridge.setPrefs(p.theme, p.lang, p.zoom);
    S.prefs = p; S.prefsSaved = r.saved;
    setTheme(p.theme); setZoom(p.zoom);
    if ('lang' in change && r.lang && r.lang !== language()) {
      try { sessionStorage.setItem('aba.back', 'settings:display'); } catch { /* (it opens on Home then) */ }
      location.reload(); return;
    }
    if (screens.settings) screens.settings.prefsChanged();
  },
  // What the install left for the welcome tour to ask ([] once it's finished: SetupLeft).
  tourLeft: () => (S.info && Array.isArray(S.info.tour) ? S.info.tour : []),
  // The tour was gone through: left is what it still owes (a "Turn on" that failed), [] for nothing.
  setupLeft: async left => {
    const had = app.tourLeft(); if (!had.length) return;
    await bridge.setupLeft(left);
    const still = had.filter(it => left.includes(it));
    S.info.tour = still.some(it => it !== 'updates') ? still : []; // (updates alone: on already, nothing to ask)
    tourChanged();
  },
  // Phone alerts are on (from Settings, which the snapshot doesn't carry): Home's "Finish setting up" leaves them out.
  phoneOn: () => S.phoneOn === true,
  sceneGo: name => { if (scene) scene.go(name || S.screen, { force: true }); },
  onFrame: f => { frameHooks.push(f); }, hasScene: () => !!scene, sceneTime: () => scene ? scene.time : 0,
  setScroll: y => scene && scene.setScroll(y), selectBait: id => scene && scene.select(id), currentAlert: () => S.alert,
};

/* ---------------- frame: the title bar, the rail ---------------- */
const railIcons = {};
function buildRail() {
  const names = { home: 'home', history: 'history', baits: 'hook', trusted: 'shield', settings: 'sliders' };
  for (const b of $$('#rail button')) {
    const n = b.dataset.nav; const ic = icon3(names[n], COLORS.dim); railIcons[n] = ic; b.querySelector('.ri').replaceWith(ic);
    b.addEventListener('click', () => go(n));
  }
}
function paintFrame() {
  const p = S.snap && S.snap.protection;
  const icy = document.body.classList.contains('icy');
  const on = S.screen === 'caught' || S.screen === 'report' ? 'home' : S.screen === 'catalog' ? 'baits' : S.screen;
  for (const b of $$('#rail button')) {
    const is = b.dataset.nav === on; b.classList.toggle('on', is); if (is) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    const col = is ? (icy ? COLORS.ice : COLORS.green) : COLORS.dim;
    if (railIcons[b.dataset.nav] && railIcons[b.dataset.nav].dataset.c !== col) { railIcons[b.dataset.nav].dataset.c = col; setIcon(railIcons[b.dataset.nav], { color: col }); }
  }
  if (p) { $('#tbState').textContent = has('state.' + p.state) ? t('state.' + p.state) : goT(p.headline); document.body.dataset.tone = TONE[p.state] || 'warn'; }
}
// The words in index.html (data-i18n: its text; data-i18n-aria: its label), in the app's language.
function localizeFrame() {
  for (const el of $$('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of $$('[data-i18n-aria]')) el.setAttribute('aria-label', t(el.dataset.i18nAria));
  fill($('#heldW'), tx('held.for', { time: h('b#heldT', '0:00') }));
}
// Said to screen readers at once (a catch, the safe test's result): the live region, emptied first
// so the same words are announced again.
function announce(text) {
  const a = $('#announce'); a.textContent = '';
  setTimeout(() => { a.textContent = text; }, 60);
}
// What the 3D scene shows, in words (the canvas itself is hidden from screen readers).
function sceneSummary(sn) {
  const el = $('#sceneSum'); if (!el || !sn) return;
  const fz = sn.frozen && sn.frozen.length;
  el.textContent = t('a11y.scene', { n: sn.baits.total, healthy: sn.baits.healthy, frozen: fz ? 'yes' : 'no', program: fz ? sn.frozen[0].program : '' });
}
function notice(text) { const n = $('#notice'); n.hidden = !text; n.textContent = text || ''; }

/* ---------------- data ---------------- */
async function loadSnap() {
  try {
    const sn = await bridge.snapshot(); S.snap = sn; notice('');
    if (dev && dev.fixedNow) setNow(sn.now);
    if (scene) scene.setBaits(sn.baits.tags);
    sceneSummary(sn);
    if (!S.holdHome) { screens.home.update(sn); paintFrame(); } // (while a catch is being shown happening, Home doesn't say it's frozen yet)
    syncCatch();
    return sn;
  } catch (e) { notice(t('frame.cantRead', { why: String(e && e.message || e) })); return null; }
}
async function loadAlert(id) {
  try { const a = await bridge.alert(id); if (id === S.alertId) { S.alert = a; screens.caught.update(a); screens.report.update(a); } return a; }
  catch (e) { return null; }
}
const loaders = {
  history: async () => screens.history.update(await bridge.history()),
  baits: async () => screens.baits.update(await bridge.baits()),
  settings: async () => { const st = await bridge.settings(); notePhone(st); screens.settings.update(st); },
  catalog: async () => screens.catalog.update(await bridge.catalog()),
  trusted: async () => screens.trusted.update(await bridge.trusted()),
};
function tourChanged() { if (S.snap) screens.home.update(S.snap, true); screens.settings.tourChanged(); }
function notePhone(st) { const on = !!(st && st.phone && st.phone.on); if (on !== S.phoneOn) { S.phoneOn = on; if (app.tourLeft().includes('phone')) tourChanged(); } }
async function reload(name, quiet) {
  try { if (loaders[name]) await loaders[name](); if (!quiet) await loadSnap(); } catch (e) { if (!quiet) toast(String(e && e.message || e), 'bad'); }
}
function watchProgress(cb) {
  let n = -1, stopped = false;
  const tick = async () => { if (stopped) return; const p = await bridge.progress(); if (!stopped && p.events.length !== n) { n = p.events.length; cb(p.events); } };
  const iv = setInterval(tick, 300); tick();
  return () => { stopped = true; clearInterval(iv); };
}

/* ---------------- what's in ice on the scene ---------------- */
// A catch in one sentence for screen readers: what, and that it's waiting for an answer.
// A notice (no program caught: AlertRow.notice) says so, with its title.
const catchWords = a => a.notice ? t('a11y.notice', { title: goT(a.title) })
  : t(a.frozenNow ? 'a11y.caughtFrozen' : 'a11y.caught', { program: a.program ? a.program.name : t('scene.aProgram') });
const catchInfo = a => ({ baitId: a.baits[0] ? a.baits[0].id : '', label: a.baits[0] ? a.baits[0].label : '', program: a.program ? a.program.name : '' });
const rowInfo = r => { const t = S.snap && S.snap.baits.tags.find(x => x.label === r.bait); return { baitId: t ? t.id : '', label: r.bait || '', program: r.program || '' }; };
// Whatever is frozen now sits in its ice cube; nothing else does.
function syncCatch() {
  const onAlert = (S.screen === 'caught' || S.screen === 'report') && S.alert;
  let want = '', info = null;
  if (onAlert) { if (S.alert.frozenNow) { want = S.alert.id; info = catchInfo(S.alert); } }
  else {
    // (a catch not shown yet is left for present(), which shows it happen)
    const w = S.snap && S.snap.waiting.find(x => x.outcome === 'frozen' && S.presented.has(x.id)); if (w) { want = w.id; info = rowInfo(w); }
  }
  if (!scene) { document.body.classList.toggle('icy', !!want); return; }
  if (S.testing || scene.catching) return;
  if (want === S.sceneCatch) { if (!want && onAlert) scene.aim(catchInfo(S.alert).baitId); return; }
  if (!want) { S.sceneCatch = ''; scene.melt(); if (onAlert) scene.aim(catchInfo(S.alert).baitId); }
  else { S.sceneCatch = want; scene.showFrozen(info); }
}

/* ---------------- navigation ---------------- */
let enterTimer = 0;
async function go(name, params = {}) {
  if (!SCREENS.includes(name)) name = 'home';
  if (name === 'caught' || name === 'report') {
    const id = params.id || S.alertId; if (!id) { name = 'home'; }
    else if (id !== S.alertId || !S.alert) {
      S.alertId = id; S.alert = null; screens.caught.reset(); screens.report.reset();
      const a = await loadAlert(id);
      if (!a) { toast(t('frame.cantOpenAlert'), 'bad'); S.alertId = ''; name = S.screen || 'home'; if (name === 'caught' || name === 'report') name = 'home'; }
    }
  }
  const same = S.screen === name;
  S.screen = name; document.body.dataset.screen = name;
  for (const s of $$('.screen')) {
    const on = s.id === name; s.classList.toggle('on', on); s.inert = !on;
    s.classList.toggle('hold', on && !!params.hold);
    if (on && (!same || params.replay) && !params.hold) { s.classList.remove('enter'); void s.offsetWidth; s.classList.add('enter'); }
  }
  entered();
  if (S.welcomeOwed && name !== 'caught' && name !== 'report' && !(S.snap && S.snap.waiting.length)) { S.welcomeOwed = false; setTimeout(() => screens.welcome.show(), 900); }
  if (S.newsOwed && name !== 'caught' && name !== 'report' && !(S.snap && S.snap.waiting.length)) { S.newsOwed = false; setTimeout(showNews, 900); }
  if (!params.keepScene) syncCatch();
  if (scene) scene.go(name, { d: params.d });
  if (name === 'report') screens.report.enterScreen();
  if (name === 'baits' && params.bait) screens.baits.select(params.bait);
  if (name === 'settings' && params.tab) screens.settings.tab(params.tab);
  paintFrame();
  if (loaders[name] && name !== 'catalog') reload(name, true);
  if (name === 'catalog' && !same) reload('catalog', true); // (it looks at the disk: once per visit)
  if (name === 'home' || name === 'baits') loadSnap();
  const focusTo = $(`#${name} h1`); if (!same && focusTo && !params.quiet) { focusTo.tabIndex = -1; focusTo.focus({ preventScroll: true }); }
}
function openAlert(id) { return go('caught', { id }); }
// Once a screen's entrance has played, parts redrawn later don't replay it.
function entered() {
  clearTimeout(enterTimer);
  enterTimer = setTimeout(() => { for (const s of $$('.screen.enter')) s.classList.toggle('enter', false); }, 4200);
}
// Play a screen's entrance again (a tab changed), or only part of it.
function replay(name, sel) {
  const s = $('#' + name); if (!s || !s.classList.contains('on')) return;
  if (sel) { const p = s.querySelector(sel); if (p) { p.classList.remove('again'); void p.offsetWidth; p.classList.add('again'); } return; }
  s.classList.remove('enter'); void s.offsetWidth; s.classList.add('enter'); entered();
}
// ABA was removed: say so, then the app closes (the Go side quits it).
function goodbye(msg) {
  const b = $('#bye'); fill(b, h('div.bye-c', h('span.mark.big'), h('h1', t('bye.title')), h('p', msg), h('p.fine', t('bye.closes'))));
  b.setAttribute('role', 'alert');
  b.hidden = false; document.body.classList.add('gone');
}
// A screen that was held back (shown, but empty) comes in now.
function reveal(name) {
  const s = $('#' + name); if (!s.classList.contains('hold')) return;
  s.classList.toggle('hold', false); s.classList.add('enter'); entered();
  // (held, its heading couldn't take the focus: it does now, unless the focus went somewhere meanwhile)
  const h1 = s.querySelector('h1');
  if (h1 && S.screen === name && (!document.activeElement || document.activeElement === document.body)) { h1.tabIndex = -1; h1.focus({ preventScroll: true }); }
}

/* ---------------- actions ---------------- */
async function answer(a, kind) {
  // ("It's mine" said "this once": exactly that, whatever ABA learns meanwhile.)
  const r = await bridge.act(kind, a.id, kind === 'trust' && !a.trustForGood ? 'once' : '');
  if (r.ok && scene && S.sceneCatch === a.id) { S.sceneCatch = ''; scene.melt(); }
  await loadAlert(a.id); await loadSnap();
  return r;
}
async function setPreset(id) {
  const r = await bridge.act('preset', '', id);
  toast(words(r, t('preset.changed'), t('preset.cantChange')), r.ok ? 'ok' : 'bad');
  await loadSnap(); if (S.screen === 'settings') await reload('settings', true);
  return r.ok;
}

// A catch that happens while the app is open: show it happen, then the decision.
async function present(id) {
  if (!id || S.presented.has(id)) return; S.presented.add(id);
  if (S.testing) return; // the safe test shows its own
  const a = await bridge.alert(id).catch(() => null); if (!a) return;
  announce(catchWords(a));
  const live = a.frozenNow && scene && !gfx.reduced;
  if (live) {
    toast(t('frame.justCaught'), 'info');
    S.sceneCatch = id; scene.clearCatch(); S.holdHome = true;
    await go('home', { keepScene: true, quiet: true });
    await Promise.race([scene.playCatch(catchInfo(a)), sleep(9000)]);
  }
  await go('caught', { id, d: 1.7 });
  S.holdHome = false; await loadSnap();
}

// The safe test, live: the fake stealer crawls in while ABA's steps are shown.
const testCard = $('#testCard');
async function runTest() {
  if (S.testing) return; S.testing = true; document.body.classList.add('testing');
  screens.home.setTestRunning(true); screens.settings.setTestRunning(true);
  if (S.screen !== 'home') await go('home', { quiet: true });
  const steps = h('ol.tc-steps'), msg = h('p.tc-msg');
  const close = h('button.btn.sm', { type: 'button', hidden: true, on: { click: () => { testCard.hidden = true; document.body.classList.remove('testing'); } } }, h('span', t('ui.close')));
  fill(testCard, h('div.tc-h', spinner(), h('strong', t('test.running'))), steps, msg, close); testCard.hidden = false; testCard.dataset.state = 'run';
  const tags = S.snap ? S.snap.baits.tags : [];
  const guess = tags.find(t => /passwords$/.test(t.id)) || tags[0];
  const info = { baitId: guess ? guess.id : '', label: guess ? guess.label : '', program: t('test.program') };
  if (scene) { S.sceneCatch = ''; scene.clearCatch(); scene.approach(info); }
  const stop = watchProgress(evs => fill(steps, evs.filter(e => e.event === 'step').map((e, i, all) => h('li', { class: i === all.length - 1 ? 'now' : 'done' }, glyph('check'), h('span', e.text)))));
  const r = await bridge.act('test');
  stop();
  for (const li of steps.children) li.className = 'done';
  const id = r.ok && r.details && typeof r.details.alertId === 'string' ? r.details.alertId : '';
  if (id) {
    S.presented.add(id);
    const a = await bridge.alert(id).catch(() => null);
    testCard.dataset.state = 'ok'; msg.textContent = t('test.caught'); announce(t('test.caught'));
    // (the fake stealer is let go once caught, so the ice lets go as the result comes up)
    if (scene && a) { S.sceneCatch = id; await Promise.race([scene.strike(catchInfo(a)), sleep(6000)]); }
    S.testing = false; testCard.hidden = true; document.body.classList.remove('testing');
    await loadSnap(); await go('caught', { id, d: 1.7 });
  } else {
    if (scene) scene.clearCatch();
    testCard.dataset.state = 'bad'; fill(msg, words(r, '', t('test.didntFinish'))); close.hidden = false;
    S.testing = false; await loadSnap();
  }
  screens.home.setTestRunning(false); screens.settings.setTestRunning(false);
}

/* ---------------- keeping up to date ---------------- */
let ticks = 0, polling = false;
async function poll() {
  if (document.hidden || polling) return; polling = true; ticks++;
  try {
    if (ticks % 2 === 0) { const p = await bridge.pending(); if (p) await present(p); }
    if (ticks % 5 === 0 && !S.testing) {
      const sn = await loadSnap();
      // a catch nobody told the app about (the open request got lost): still show it
      if (sn && S.started) { const w = sn.waiting.find(x => !S.presented.has(x.id) && Date.parse(x.time) > S.started); if (w) await present(w.id); }
    }
    if ((S.screen === 'caught' || S.screen === 'report') && S.alertId) {
      const a = S.alert, hot = a && (a.frozenNow || (a.report && a.report.pending));
      if (ticks % (hot ? 3 : 10) === 0) { await loadAlert(S.alertId); syncCatch(); }
    } else if (loaders[S.screen] && S.screen !== 'catalog' && ticks % 12 === 0) await reload(S.screen, true);
  } finally { polling = false; }
}

/* ---------------- start ---------------- */
async function startLocked(info) {
  const lk = createLocked(app);
  const load = async () => { try { lk.update(await bridge.locked(), info.alert); $('#tbState').textContent = t('frame.locked'); } catch { lk.update(null, info.alert); } };
  lk.update(null, info.alert); await load();
  if (!gfx.manual) setInterval(() => { if (!document.hidden) load(); }, 5000);
}

async function startFull(info) {
  const [home, caught, report, history, baits, settings, catalog, trusted, welcome, whatsnew] = await Promise.all([
    import('./js/screens/home.js'), import('./js/screens/caught.js'), import('./js/screens/report.js'),
    import('./js/screens/history.js'), import('./js/screens/baits.js'), import('./js/screens/settings.js'),
    import('./js/screens/catalog.js'), import('./js/screens/trusted.js'), import('./js/screens/welcome.js'), import('./js/screens/whatsnew.js')]);
  // The scene first (the screens hook into its clock); without WebGL there is none.
  if (gfx.tier !== 'none') {
    try {
      const m = await import('./js/scene.js');
      const heldI = $('#held .held-i'); heldI.replaceWith(icon3('snow', COLORS.ice));
      $('#intruder .in-i').replaceWith(icon3('virus', COLORS.red, { live: true }));
      $('#loneTag .tile').append(icon3('hook', COLORS.ice));
      scene = m.createScene({
        canvas: $('#gl'), tier: gfx.tier, reduced: gfx.reduced, manual: gfx.manual,
        els: { tags: $('#tags'), intruder: $('#intruder'), held: $('#held'), flash: $('#flash'), lone: $('#loneTag') },
        onTag: id => { if (S.screen === 'baits') screens.baits.select(id); else go('baits', { bait: id }); },
      });
      scene.onFrame(t => { for (const f of frameHooks) f(t); });
      scene.setTheme(isLight()); onTheme(l => scene && scene.setTheme(l));
      if (info.selftest || info.probe) scene.setKeepAwake(true);
      layout();
    } catch (e) { console.warn('No 3D scene:', e); scene = null; root.dataset.gfx = 'none'; }
  }
  if (!scene) $('#gl').hidden = true;
  buildRail();
  screens.home = home.createHome(app); screens.caught = caught.createCaught(app); screens.report = report.createReport(app);
  screens.history = history.createHistory(app); screens.baits = baits.createBaits(app); screens.settings = settings.createSettings(app);
  screens.catalog = catalog.createCatalog(app); screens.trusted = trusted.createTrusted(app); screens.welcome = welcome.createWelcome(app);
  screens.whatsnew = whatsnew.createWhatsNew(app);

  const sn = await loadSnap();
  S.started = Date.now() - 5000;
  const want = dev && dev.screen;
  const startId = info.alert || (dev && dev.alert) || (sn && sn.waiting[0] ? sn.waiting[0].id : '') || '';
  let a = null;
  if (startId && (!want || want === 'caught' || want === 'report')) { S.alertId = startId; a = await loadAlert(startId); }
  if (a) {
    S.presented.add(a.id); for (const w of (sn ? sn.waiting : [])) S.presented.add(w.id);
    // Opened on a catch: the last scuttle onto the bait, the ice, then the words.
    const intro = a.frozenNow && scene && !gfx.reduced && !want;
    if (a.frozenNow) announce(catchWords(a));
    if (intro) {
      // The words come in when the ice shuts: by the scene's clock, however slow the machine.
      await go('caught', { id: a.id, keepScene: true, hold: true }); S.sceneCatch = a.id;
      scene.playCatch(catchInfo(a), { crawl: 1.1, from: .7 });
      Promise.race([scene.whenFrozen(), sleep(7000)]).then(() => reveal('caught'));
    }
    else await go(want === 'report' ? 'report' : 'caught', { id: a.id });
  } else {
    S.alertId = ''; for (const w of (sn ? sn.waiting : [])) S.presented.add(w.id);
    // (the window was reloaded for another language: back where that was picked)
    let back = ''; try { back = sessionStorage.getItem('aba.back') || ''; sessionStorage.removeItem('aba.back'); } catch { /* none */ }
    if (back === 'settings:display' && (!want || want === 'settings')) { info.welcome = false; S.newsOwed = false; await go('settings', { tab: 'display' }); }
    else await go(want && want !== 'caught' && want !== 'report' ? want : 'home');
  }

  if (!gfx.manual) setInterval(poll, 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { ticks = 4; poll(); } });
  // The first time ABA opens after it's installed (Setup's last page opens it): the tour, which asks
  // what Setup didn't and ends with the safe test. Not over a catch: that comes first, and the tour
  // follows once you leave it.
  if (app.tourLeft().includes('phone')) bridge.settings().then(notePhone).catch(() => {});
  if (info.welcome && !want) { if (a) S.welcomeOwed = true; else screens.welcome.show(); }
  // The first time ABA opens after an update: what it brought ("What's new", never with the tour).
  // Not over a catch either: it waits until you leave it.
  else if (newsLeft().length && !want) { if (a) S.newsOwed = true; else setTimeout(showNews, 700); }
}
const newsLeft = () => (S.info && Array.isArray(S.info.whatsNew) ? S.info.whatsNew : []);
function showNews() {
  if (S.testing || (screens.welcome && screens.welcome.open)) return;
  if (screens.whatsnew.show(newsLeft())) S.info.whatsNew = [];
}

(async () => {
  const info = await bridge.info(); // waits on the Go side until the guard is in place
  S.info = info;
  setOS(info.os);
  const prefs = info.prefs || {};
  S.prefs = { theme: prefs.theme || 'system', lang: prefs.lang || 'system', zoom: prefs.zoom || 100 };
  setTheme(S.prefs.theme, info.systemTheme); setZoom(S.prefs.zoom);
  await setLanguage(info.lang || 'en');
  localizeFrame();
  if (info.softwareGL) gfx.software();
  document.body.dataset.mode = info.mode === 'full' ? 'full' : 'locked';
  $('#ver').textContent = info.version || '';
  if (info.mode === 'full') await startFull(info); else await startLocked(info);
  if (info.selftest || info.probe) diag(info, scene);
  // Development and tests: step the page by hand.
  if (dev) {
    const seen = new WeakMap();
    window.__aba = {
      app, S, screens, go, present, violations, gfx,
      frame(t) { for (const an of document.getAnimations()) { if (!seen.has(an)) seen.set(an, t); an.pause(); an.currentTime = Math.max(0, (t - seen.get(an)) * 1000); } if (scene) scene.frame(t); },
      revealAll: () => screens.report && screens.report.revealAll(), scroll: y => { $('#report').scrollTop = y; if (scene) scene.setScroll(y); },
      reportHeight: () => $('#report .r-wrap').scrollHeight,
      scene: () => scene,
    };
    window.__abaReady = true;
  }
  if (info.selftest) await selftest(info, scene);
})().catch(e => {
  window.__abaErrors.push('start: ' + String(e && e.stack || e));
  notice(t('frame.cantStart', { why: String(e && e.message || e) }));
  document.body.dataset.mode = document.body.dataset.mode === 'loading' ? 'failed' : document.body.dataset.mode;
  bridge.selftestDone(JSON.stringify({ error: String(e && e.stack || e) })).catch(() => {});
});
