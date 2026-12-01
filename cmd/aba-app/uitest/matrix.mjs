// Every screen in every language and theme: a picture of each, and what got
// cut off or ran out of its box. Development tool (the same checks run in
// i18n.test.mjs).
//   node matrix.mjs [out dir] [lang,lang] [theme,theme] [screen,screen]
import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';
import { start } from './server.mjs';

export const LANGS = ['en', 'es', 'pt-BR', 'fr', 'de'];
export const THEMES = ['dark', 'light'];
// name -> [query, what to do before the picture]
export const SCREENS = {
  home: ['home=protected'],
  'home-frozen': ['home=frozen&screen=home'],
  'home-setup': ['home=protected&welcomed=1&tour=phone,clipboard,miners,netshield'],
  caught: ['home=frozen&screen=caught'],
  'caught-killed': ['home=protected&alert=frozen-sent&screen=caught', 'kill'],
  'caught-browser-kept': ['home=protected&alert=browser-kept&screen=caught'],
  'caught-browser-onscreen': ['home=protected&alert=browser-onscreen&screen=caught'],
  // a notice: no program caught (ransomware undo turned off)
  'caught-notice': ['home=protected&alert=notice&screen=caught'],
  report: ['home=frozen&screen=report&stageh=900', 'tall'],
  history: ['home=frozen&screen=history'],
  baits: ['home=protected&screen=baits'],
  catalog: ['home=protected&screen=catalog'],
  trusted: ['home=protected&screen=trusted'],
  'set-protection': ['home=protected&screen=settings'],
  'set-traps': ['home=protected&screen=settings', 'tab:traps'],
  'set-netshield': ['home=protected&screen=settings', 'tab:netshield'],
  'set-phone': ['home=protected&screen=settings', 'tab:phone'],
  'set-updates': ['home=protected&screen=settings&update=1', 'tab:updates'],
  'set-upkeep': ['home=protected&screen=settings', 'tab:upkeep'],
  'set-display': ['home=protected&screen=settings', 'tab:display'],
  'set-undo': ['home=protected&screen=settings&settings=undo', 'tab:undo'],
  'report-undo': ['home=protected&alert=ransomware&screen=report&settings=undo', 'undo'],
  // a Windows host program: what it ran, its add-ons, the chain, a security company
  'caught-host': ['home=protected&alert=host-program&screen=caught'],
  'report-host': ['home=protected&alert=host-program&screen=report&stageh=900', 'tall'],
  'report-hostile': ['home=protected&alert=hostile&screen=report&stageh=900', 'tall'],
  welcome: ['home=protected&welcome=1'],
  'welcome-shield': ['home=protected&welcome=1', 'tour:3'],
  whatsnew: ['home=protected&whatsnew=1', 'news'],
  locked: ['mode=locked&home=frozen'],
  'locked-notice': ['mode=locked&home=protected&alert=notice&open=1'],
  dialog: ['home=protected&screen=settings', 'tab:upkeep,remove'],
};

export async function openScreen(browser, base, name, lang, theme, { width = 1440, height = 900, dpr = 1, extra = '', ...ctxOpts } = {}) {
  const [q, act] = SCREENS[name];
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: dpr, colorScheme: theme, locale: lang === 'en' ? 'en-US' : lang, ...ctxOpts });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  await page.goto(`${base}?manual=1&fast=1&${q}&theme=${theme}&lang=${lang}${extra ? '&' + extra : ''}`);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  await page.evaluate(() => document.fonts.ready);
  const step = (a, b) => page.evaluate(([x, y]) => { for (let t = x; t <= y; t += .25) window.__aba.frame(t); }, [a, b]);
  await step(0, 9);
  for (const a of (act || '').split(',').filter(Boolean)) {
    if (a.startsWith('tab:')) { await page.evaluate(tab => window.__aba.screens.settings.tab(tab), a.slice(4)); await step(9, 14); }
    if (a === 'kill') { await page.locator('#caught [data-act=kill]').click(); await page.waitForTimeout(400); await step(9, 14); }
    if (a === 'tall') { await page.evaluate(() => window.__aba.revealAll()); }
    if (a.startsWith('tour:')) { for (let i = 0; i < +a.slice(5); i++) { await page.locator('#welcome .wl-foot .btn.primary').click(); await page.waitForTimeout(250); } await step(9, 14); }
    if (a === 'undo') { await page.locator('.r-undo .ud-btns .btn').first().click(); await page.locator('.r-undo .ud-btns .btn.primary').first().waitFor(); await page.waitForTimeout(200); await step(9, 14); }
    if (a === 'news') { await page.waitForSelector('#whatsnew:not([hidden])'); await step(9, 14); }
    if (a === 'remove') { await page.locator('#settings .s-danger .btn.kill').click(); await page.waitForTimeout(200); await step(14, 16); }
  }
  await page.waitForTimeout(120);
  return { page, ctx, errors };
}

// What ran out of its box: text cut off where it isn't meant to be (no
// ellipsis, no line clamp), or a visible element outside the window.
export function overflowCheck(page) {
  return page.evaluate(() => {
    const out = [];
    const W = document.documentElement.clientWidth, H = document.documentElement.clientHeight;
    const vis = el => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && +cs.opacity !== 0; };
    const overlay = document.querySelector('#welcome:not([hidden]),#whatsnew:not([hidden])');
    const roots = [overlay ? null : document.querySelector('.screen.on'), document.querySelector('#welcome:not([hidden]) .wl-card'), document.querySelector('#whatsnew:not([hidden]) .wn-card'), document.querySelector('.dlg'), document.querySelector('#locked'), document.querySelector('#rail'), document.querySelector('.titlebar')].filter(Boolean);
    for (const root of roots) {
      for (const el of root.querySelectorAll('*')) {
        if (!vis(el) || el.closest('[hidden]') || el.closest('.s-pane[hidden]')) continue;
        if (el.closest('.r-wrap') || el.closest('#report')) { /* the report scrolls: only width counts */ }
        const cs = getComputedStyle(el);
        const text = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
        if (!text) continue;
        const clipsX = el.scrollWidth > el.clientWidth + 2 && cs.overflowX !== 'visible';
        const clipsY = el.scrollHeight > el.clientHeight + 3 && cs.overflowY === 'hidden' && !cs.webkitLineClamp?.match(/\d/);
        const ellipsis = cs.textOverflow === 'ellipsis';
        if ((clipsX && !ellipsis) || clipsY) out.push({ what: 'clipped', el: el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : ''), text: el.textContent.trim().slice(0, 80) });
        if (ellipsis && clipsX && el.textContent.trim().length > 0 && !el.closest('.btag,.rq-i,.row,.hw-t,.fl-card,.hm,.c-prog,.tb-state,.bh-checks,.nr-list,.na-list,.bars,.rev,.ev,.g-mid,.bt-l,.in-l,#intruder,.uh-ver,.s-tabs,.nl-puck,.zip')) out.push({ what: 'ellipsis', el: el.tagName.toLowerCase() + '.' + String(el.className).trim().split(/\s+/).join('.'), text: el.textContent.trim().slice(0, 80) });
        const r = el.getBoundingClientRect();
        let sc = el.parentElement; while (sc && sc !== document.body && !/(auto|scroll)/.test(getComputedStyle(sc).overflowY + getComputedStyle(sc).overflowX)) sc = sc.parentElement;
        const scrolls = sc && sc !== document.body;
        if (!scrolls && !el.closest('#report') && (r.right > W + 1 || r.bottom > H + 1) && !el.closest('.dial')) out.push({ what: 'outside', el: el.tagName.toLowerCase() + '.' + String(el.className).trim().split(/\s+/).join('.'), text: el.textContent.trim().slice(0, 60) });
      }
    }
    // a message key that leaked instead of words ("ns.cap.off")
    const body = document.body.innerText;
    const leaks = body.match(/\b(?:[a-z]+\.){1,3}[a-z][A-Za-z-]+\b/g) || [];
    for (const l of leaks) if (/^(home|caught|report|ns|tr|bait|cat|pf|upd|doc|wl|wn|disp|hist|chart|prot|learn|trap|canary|tab|btn|ui|frame|state|setup|row|did|moment|event|gist|strip|td|bot|send|flow|files|prog|ev|seen|full|tools|ioc|chk|act|tier|ch|via|rel|dz|tour|time|size|ago|day|knob|preset|held|bye|test|locked|nav|screen|where|addr|tl|todo|path|pat|ex|weekly|push|catch|word|scene|ud|sig|pl|sec|mod)\./.test(l)) out.push({ what: 'key', text: l });
    return out;
  });
}

if (process.argv[1] && process.argv[1].endsWith('matrix.mjs')) {
  const [outDir = 'out/matrix', langs = LANGS.join(','), themes = THEMES.join(','), screens = Object.keys(SCREENS).join(','), extra = ''] = process.argv.slice(2);
  fs.mkdirSync(outDir, { recursive: true });
  const srv = await start(0);
  const browser = await chromium.launch({ args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
  const report = {};
  const jobs = [];
  for (const lang of langs.split(',')) for (const theme of themes.split(',')) for (const name of screens.split(',')) jobs.push([lang, theme, name]);
  const work = async () => { while (jobs.length) { const [lang, theme, name] = jobs.shift(); await one(lang, theme, name); } };
  async function one(lang, theme, name) {
    const tall = SCREENS[name][1] === 'tall';
    const { page, ctx, errors } = await openScreen(browser, srv.url, name, lang, theme, { extra });
    const issues = await overflowCheck(page);
    if (errors.length) issues.push(...errors.map(e => ({ what: 'error', text: e })));
    if (tall) { const hgt = await page.evaluate(() => window.__aba.reportHeight()); await page.setViewportSize({ width: 1440, height: Math.min(6000, hgt + 60) }); await page.evaluate(() => window.__aba.revealAll()); await page.waitForTimeout(150); }
    await page.screenshot({ path: path.join(outDir, `${name}--${lang}--${theme}.png`) });
    if (issues.length) report[`${name}--${lang}--${theme}`] = issues;
    await ctx.close();
    process.stdout.write('.');
  }
  await Promise.all([work(), work(), work(), work()]);
  fs.writeFileSync(path.join(outDir, 'issues.json'), JSON.stringify(report, null, 1));
  console.log('\n' + Object.keys(report).length + ' with issues');
  await browser.close(); await srv.close();
}
