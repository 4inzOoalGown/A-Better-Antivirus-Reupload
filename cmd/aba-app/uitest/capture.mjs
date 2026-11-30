// Screenshots and videos of the real page on the mock bridge.
//   node capture.mjs shots [name…]     -> out/<name>.png (1440x900 @2x)
//   node capture.mjs videos [name…]    -> out/<name>.mp4 (H.264, 30 fps)
//   OUT=<dir> to write somewhere else; CHANNEL=chromium for Playwright's own browser.
import { chromium } from 'playwright';
import fs from 'node:fs'; import path from 'node:path'; import { execFileSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { start } from './server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = process.env.OUT || path.join(HERE, 'out'); fs.mkdirSync(OUT, { recursive: true });
const TMP = path.join(HERE, '.frames');
const FFMPEG = process.env.FFMPEG || (fs.existsSync('/opt/homebrew/bin/ffmpeg') ? '/opt/homebrew/bin/ffmpeg' : 'ffmpeg');
const srv = await start(0);
const channel = process.env.CHANNEL || 'chrome';
const browser = await chromium.launch({ channel: channel === 'chromium' ? undefined : channel, headless: true, args: ['--use-angle=metal', '--enable-gpu', '--ignore-gpu-blocklist', '--enable-unsafe-swiftshader', '--hide-scrollbars'] });
const [mode, ...rest] = process.argv.slice(2);

async function open(query, dpr = 2, h = 900, w = 1440) {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: dpr }); const page = await ctx.newPage();
  page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') console.log('[page]', m.text()); }); page.on('pageerror', e => console.log('[pageerror]', e.message));
  await page.goto(srv.url + '?manual=1&' + (/slow=1/.test(query) ? '' : 'fast=1&') + query + (process.env.EXTRA ? '&' + process.env.EXTRA : '')); await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  await page.evaluate(() => document.fonts.ready);
  return page;
}
const step = (page, from, to, dt = 1 / 10) => page.evaluate(([a, b, d]) => { for (let t = a; t <= b + 1e-6; t += d) window.__aba.frame(t); }, [from, to, dt]);
const settle = page => page.evaluate(() => new Promise(r => setTimeout(r, 120)));

// name -> [query, what to do before the picture]
const SHOTS = {
  '01-home': ['home=protected'],
  '02-home-frozen': ['home=frozen&screen=home'],
  '03-caught': ['home=frozen&screen=caught'],
  '04-report': ['home=frozen&screen=report', 'full'],
  '05-history': ['home=frozen&screen=history'],
  '06-baits': ['home=protected&screen=baits'],
  '07-settings': ['home=protected&screen=settings'],
  '08-locked': ['mode=locked'],
  '09-locked-frozen': ['mode=locked&home=frozen'],
  '10-caught-killed': ['home=frozen&screen=caught', 'kill'],
  '11-report-cannot-tell': ['home=protected&alert=cannot-tell&screen=report', 'full'],
  '12-report-nothing-sent': ['home=frozen&alert=frozen-nothing-sent&screen=report', 'full'],
  '13-caught-hostile': ['home=protected&alert=hostile&screen=caught'],
  '14-report-hostile': ['home=protected&alert=hostile&screen=report', 'full'],
  '15-report-miner': ['home=protected&alert=miner&screen=report', 'full'],
  '16-bait-contents': ['home=protected&screen=baits', 'inside'],
  // the extras (extras.test.mjs)
  '40-home-chart': ['home=protected'],
  '41-baits-replant': ['home=protected&screen=baits', 'pick:desktop-passwords'],
  '17-safe-test-running': ['home=protected&slow=1', 'test'],
  '18-settings-strict': ['home=protected&screen=settings', 'strict'],
  '19-home-alert-only': ['home=protected', 'alertonly'],
  '20-home-light': ['home=protected&tier=light'],
  '21-caught-light': ['home=frozen&screen=caught&tier=light'],
  // CLI parity
  '22-settings-protection': ['home=protected&screen=settings'],
  '23-settings-custom': ['home=protected&screen=settings&settings=custom'],
  '24-settings-traps': ['home=protected&screen=settings', 'tab:traps'],
  '25-settings-phone': ['home=protected&screen=settings', 'tab:phone'],
  '26-settings-phone-email': ['home=protected&screen=settings&settings=custom', 'tab:phone'],
  '27-settings-phone-new': ['home=protected&screen=settings&nophone=1', 'phone-new'],
  '28-settings-updates': ['home=protected&screen=settings&update=1', 'tab:updates'],
  '29-settings-upkeep': ['home=protected&screen=settings', 'tab:upkeep'],
  '30-settings-upkeep-fixed': ['home=protected&screen=settings', 'doctor-fix'],
  // NetShield
  '50-netshield': ['home=protected&screen=settings', 'tab:netshield'],
  '51-netshield-lists': ['home=protected&screen=settings', 'ns-open'],
  '52-netshield-off': ['home=protected&screen=settings&nsoff=1&nsempty=1', 'tab:netshield'],
  '53-netshield-paused': ['home=protected&screen=settings&nspaused=1', 'tab:netshield'],
  '54-netshield-starting': ['home=protected&screen=settings&nsstarting=1&nsempty=1', 'tab:netshield'],
  '31-settings-uninstall': ['home=protected&screen=settings', 'uninstall'],
  '32-catalog': ['home=protected&screen=catalog'],
  '33-catalog-added': ['home=protected&screen=catalog', 'add-bait'],
  '34-catalog-own-file': ['home=protected&screen=catalog', 'own-file'],
  '35-baits-new-gem': ['home=protected&screen=catalog', 'add-then-web'],
  '36-trusted': ['home=protected&screen=trusted'],
  '37-trusted-add-rule': ['home=protected&screen=trusted', 'add-rule'],
  '38-trusted-take-back': ['home=protected&screen=trusted', 'take-back'],
  '39-report-export': ['home=frozen&screen=report', 'export'],
  '40-welcome-1': ['home=protected&welcome=1', 'tour:0'],
  '41-welcome-2-phone': ['home=protected&welcome=1&nophone=1', 'tour:1'],
  '42-welcome-3-traps': ['home=protected&welcome=1', 'tour:2'],
  '43-welcome-4-netshield': ['home=protected&welcome=1', 'tour:3'],
  '44-welcome-5-updates': ['home=protected&welcome=1', 'tour:4'],
  '45-welcome-6-test': ['home=protected&welcome=1', 'tour:5'],
  '45-locked-after-test': ['mode=locked'],
};
const nextStep = async page => { await page.click('.wl-foot .btn.primary'); await settle(page); };
const WHAT = {
  'phone-new': async page => { await page.evaluate(() => window.__aba.screens.settings.tab('phone')); await page.click('.seg.chan button[data-v=discord]'); await page.fill('#sp-phone input[type=password]', 'https://discord.com/api/webhooks/1234/abcdef'); },
  'doctor-fix': async page => { await page.evaluate(() => window.__aba.screens.settings.tab('upkeep')); await page.waitForSelector('.dc-list li'); await page.click('.s-doctor .btn.primary'); await page.waitForSelector('.dc-fixed li'); },
  uninstall: async page => { await page.evaluate(() => window.__aba.screens.settings.tab('upkeep')); await page.click('.dz-p .tick'); await page.click('.s-danger .btn.kill'); await page.waitForSelector('.dlg.danger'); },
  'add-bait': async page => { await page.click('.cc[data-bait=atomic] .btn.primary'); await page.waitForSelector('.cc[data-bait=atomic].planted'); },
  'own-file': async page => { await page.click('.cat-tabs button[data-cat=Custom]'); await page.fill('.cc.own input', 'C:\\Users\\sam\\Desktop\\bank logins.txt'); },
  'add-then-web': async page => { await page.click('.cc[data-bait=atomic] .btn.primary'); await page.waitForSelector('.cc[data-bait=atomic].planted'); await page.evaluate(() => window.__aba.go('baits', { bait: 'atomic' })); await settle(page); },
  'add-rule': async page => { await page.click('#trusted .hd-btns .btn'); await page.fill('.dlg input', 'C:\\Program Files\\Backblaze\\bzbui.exe'); await page.click('.ar-tricks .tog'); await page.waitForSelector('.ar-warn:not([hidden])'); },
  'take-back': async page => { await page.click('.tr .btn'); await page.waitForSelector('.dlg'); },
  export: async page => { await page.evaluate(() => window.__aba.revealAll()); await page.click('.r-tools .btn'); await page.waitForSelector('.ex-where'); },
};


if (mode === 'shots') {
  for (const name of (rest.length ? rest : Object.keys(SHOTS))) {
    const [q, what] = SHOTS[name]; let page = await open(q);
    if (what === 'full') { await step(page, 0, 2); const hgt = await page.evaluate(() => { window.__aba.revealAll(); return window.__aba.reportHeight(); }); await page.context().close(); page = await open(q + '&stageh=856', 2, hgt + 44); await page.evaluate(() => window.__aba.revealAll()); }
    await step(page, 0, 9);
    if (what === 'kill') { await page.click('button[data-act=kill]'); await page.waitForSelector('.c-result[data-kind=ok]'); await settle(page); await step(page, 9, 13); }
    if (what && what.startsWith('pick:')) { await page.evaluate(id => window.__aba.screens.baits.select(id), what.slice(5)); await step(page, 9, 11); }
    if (what === 'inside') { await page.evaluate(() => window.__aba.screens.baits.select('desktop-passwords')); await step(page, 9, 10); await page.click('.bd-btns button:first-child'); await page.waitForSelector('.dlg'); await step(page, 10, 12); }
    if (what === 'test') { await page.evaluate(() => { window.__aba.app.runTest(); }); await page.waitForSelector('.tc-steps li:nth-child(2)'); await step(page, 9, 11.6); }
    if (what === 'strict') { await page.click('button[data-preset=strict]'); await settle(page); await step(page, 9, 12); }
    if (what === 'alertonly') { await page.focus('.dial'); await page.keyboard.press('ArrowLeft'); await settle(page); await step(page, 9, 12); }
    if (what === 'ns-open') { await page.evaluate(() => window.__aba.screens.settings.tab('netshield', true)); await settle(page); await step(page, 9, 12); await page.click('.nl-head'); await settle(page); await step(page, 12, 14); }
    if (what && what.startsWith('tab:')) { await page.evaluate(t => window.__aba.screens.settings.tab(t, true), what.slice(4)); await settle(page); await step(page, 9, 12); }
    if (what && what.startsWith('tour:')) { for (let i = 0; i < +what.slice(5); i++) await nextStep(page); await step(page, 9, 12); }
    if (WHAT[what]) { await WHAT[what](page); await settle(page); await step(page, 9, 12); }
    await settle(page);
    await page.screenshot({ path: path.join(OUT, name + '.png') }); console.log('shot', name); await page.context().close();
  }
}

if (mode === 'videos') {
  const FPS = 30;
  const plans = {
    // Home comes up: the web draws itself, gems pop, panels slide in
    'v1-home': { q: 'home=protected', dur: 9 },
    // a catch while the app is open: the crawl, the freeze, the ice wave, the Caught screen
    'v2-freeze': { q: 'home=protected', dur: 12, pre: 12, ev: [[.8, () => { window.__abaDev.catchNow('frozen-sent'); window.__aba.present('20261127-140207-7f3a'); }]] },
    // from the catch into the full report, scrolling
    'v3-report': { q: 'home=frozen&screen=caught', dur: 14, pre: 6, ev: [[1.2, () => window.__aba.go('report')]], scroll: [3.4, 13.2] },
    // the app opening on a catch
    'v4-open-on-catch': { q: 'home=frozen&open=1', dur: 8 },
    // the knob: alert only -> balanced -> strict
    // the welcome tour, the first time ABA opens
    'v6-welcome-tour': { q: 'home=protected&welcome=1&nophone=1', dur: 28, ev: [[5, () => document.querySelector('.wl-foot .btn.primary').click()], [9.5, () => document.querySelector('.wl-foot .btn.primary').click()], [14, () => document.querySelector('.wl-foot .btn.primary').click()], [18, () => document.querySelector('.wl-foot .btn.primary').click()], [22, () => document.querySelector('.wl-foot .btn.primary').click()]] },
    // add a bait from the catalog, then see its gem appear on the web
    'v7-add-bait': { q: 'home=protected&screen=baits', dur: 14, pre: 5, ev: [[1, () => document.querySelector('#baits .hd-btns .btn').click()], [4.5, () => document.querySelector('.cc[data-bait=atomic] .btn.primary').click()], [8, () => document.querySelector('.cc[data-bait=atomic] .lnk').click()]] },
    // phone alerts: pick ntfy, type a topic, save, the test arrives
    'v8-phone-setup': { q: 'home=protected&screen=settings&nophone=1', dur: 12, pre: 4, ev: [[.6, () => document.querySelector('.s-tabs button[data-tab=phone]').click()], [2.4, () => document.querySelector('.seg.chan button[data-v=ntfy]').click()],
      [4, () => { const i = [...document.querySelectorAll('#sp-phone label.fl')].find(l => /^Topic/.test(l.textContent)).querySelector('input'); i.value = 'aba-k3m9q2x7wd-alerts'; i.dispatchEvent(new Event('input')); }],
      [5.5, () => document.querySelector('.seg.tier button[data-v=critical]').click()], [7, () => document.querySelector('.pf-foot .btn.primary').click()]] },
    // NetShield: its tab, the lists' expander, a list switched on, a pause
    'v9-netshield': { q: 'home=protected&screen=settings', dur: 15, pre: 4, ev: [[.6, () => document.querySelector('.s-tabs button[data-tab=netshield]').click()], [3, () => document.querySelector('.nl-head').click()],
      [5.5, () => document.querySelector('.nl-all li[data-list=adult] .tog').click()], [8, () => document.querySelector('.nl-head').click()],
      [10, () => [...document.querySelectorAll('.nh-pb .btn')].find(b => /1 hour/.test(b.textContent)).click()], [12.5, () => document.querySelector('.nh-pause .btn').click()]] },
    'v5-knob': { q: 'home=protected&screen=settings', dur: 8, pre: 5, ev: [[.6, () => document.querySelector('button[data-preset=alert]').click()], [2.8, () => document.querySelector('button[data-preset=balanced]').click()], [5, () => document.querySelector('button[data-preset=strict]').click()]] },
  };
  for (const name of (rest.length ? rest : Object.keys(plans))) {
    const p = plans[name]; fs.rmSync(TMP, { recursive: true, force: true }); fs.mkdirSync(TMP, { recursive: true });
    const page = await open(p.q, 1);
    let t0 = 0; if (p.pre) { await step(page, 0, p.pre); t0 = p.pre; }
    const ev = (p.ev || []).slice(); let maxScroll = 0;
    for (let f = 0; f < p.dur * FPS; f++) {
      const t = f / FPS; while (ev.length && t >= ev[0][0]) { await page.evaluate(ev.shift()[1]); await settle(page); }
      if (p.scroll && t > p.scroll[0]) { if (!maxScroll) maxScroll = await page.evaluate(() => window.__aba.reportHeight() - document.querySelector('#report').clientHeight); const k = Math.min(1, (t - p.scroll[0]) / (p.scroll[1] - p.scroll[0])); const e = k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2; await page.evaluate(y => window.__aba.scroll(y), e * maxScroll); }
      await page.evaluate(tt => window.__aba.frame(tt), t0 + t);
      await page.screenshot({ path: path.join(TMP, `f${String(f).padStart(4, '0')}.jpg`), type: 'jpeg', quality: 92 });
      if (f % 60 === 0) console.log(name, 'frame', f);
    }
    execFileSync(FFMPEG, ['-y', '-loglevel', 'error', '-framerate', String(FPS), '-i', path.join(TMP, 'f%04d.jpg'), '-c:v', 'libx264', '-preset', 'slow', '-crf', '23', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', path.join(OUT, name + '.mp4')]);
    console.log('video', name); await page.context().close();
  }
  fs.rmSync(TMP, { recursive: true, force: true });
}
await browser.close(); await srv.close();
