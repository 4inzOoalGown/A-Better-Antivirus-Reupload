// Accessibility of the app's page: axe-core (WCAG 2.1 A and AA) on every
// screen in both themes, the keyboard alone through the key flows (Home,
// a catch with Kill it, the report, Settings), what a screen reader is
// told, Windows High Contrast (forced colors), and 200 % text.
//
// axe runs inside the page, so these pages are opened with the CSP
// bypassed (the other tests keep it); nothing else differs.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { chromium } from 'playwright';
import { start } from './server.mjs';
import { SCREENS, openScreen, overflowCheck } from './matrix.mjs';

const require = createRequire(import.meta.url);
const AXE = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const OUT = process.env.OUT || '';
let srv, browser;
before(async () => {
  srv = await start(0);
  browser = await chromium.launch({ channel: process.env.CHANNEL || undefined, headless: true, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
});
after(async () => { await browser.close(); await srv.close(); });

async function open(query, { theme = 'dark', width = 1440, height = 900, csp = true, ...o } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, colorScheme: theme, bypassCSP: !csp, ...o });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.goto(srv.url + '?manual=1&fast=1&theme=' + theme + '&' + query);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  await page.evaluate(() => document.fonts.ready);
  const settle = (a = 0, b = 9) => page.evaluate(([x, y]) => { for (let t = x; t <= y; t += .25) window.__aba.frame(t); }, [a, b]);
  await settle();
  return { page, ctx, errors, settle };
}

async function axe(page) {
  await page.addScriptTag({ content: AXE });
  return page.evaluate(async () => {
    // (the 3D canvas is decoration, hidden from screen readers; the bait tags over it are reached on the Baits screen)
    const r = await window.axe.run({ exclude: [['#gl']] }, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] }, resultTypes: ['violations'] });
    return r.violations.map(v => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 4).map(n => n.target.join(' ') + ' :: ' + (n.failureSummary || '').split('\n').slice(1, 2).join('')) }));
  });
}

/* ---------------- axe on every screen, both themes ---------------- */
for (const theme of ['dark', 'light']) {
  for (const name of Object.keys(SCREENS)) {
    test(`a11y: axe finds nothing on ${name} (${theme})`, async () => {
      const { page, ctx } = await openScreen(browser, srv.url, name, 'en', theme, { bypassCSP: true });
      const v = await axe(page);
      if (OUT) fs.writeFileSync(path.join(OUT, `axe-${name}-${theme}.json`), JSON.stringify(v, null, 1));
      await ctx.close();
      assert.deepEqual(v, [], JSON.stringify(v, null, 1));
    });
  }
}

/* ---------------- the keyboard alone ---------------- */
const focused = page => page.evaluate(() => {
  const a = document.activeElement; if (!a || a === document.body) return { what: 'body' };
  const cs = getComputedStyle(a), r = a.getBoundingClientRect();
  return { what: (a.getAttribute('aria-label') || a.innerText || a.id || a.tagName).trim().split('\n')[0].slice(0, 40), outline: cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 1, visible: r.width > 0 && r.height > 0 };
});

for (const theme of ['dark', 'light']) {
  test(`a11y: Tab goes through Home and round to the rail in order, every stop shows its focus, nothing traps it (${theme})`, async () => {
    const { page, ctx } = await open('home=protected', { theme });
    const stops = [];
    for (let i = 0; i < 30; i++) { await page.keyboard.press('Tab'); stops.push(await focused(page)); }
    const names = stops.map(s => s.what);
    for (const want of ['Home', 'History', 'Baits', 'Trusted', 'Settings', 'Protection level', 'Run the safe test']) assert.ok(names.some(n => n.startsWith(want)), `Tab never reaches ${want}: ${names.join(' | ')}`);
    // (the screen's heading has the focus first, so Tab goes into the screen, then the window's buttons, then round to the rail)
    assert.ok(names.findIndex(n => n.startsWith('Protection level')) < names.indexOf('Home'), 'the screen comes first, then round to the rail');
    for (const s of stops.filter(s => s.what !== 'body')) { assert.ok(s.visible, `focus on something not shown: ${s.what}`); assert.ok(s.outline, `no focus ring on ${s.what}`); }
    assert.ok(new Set(names).size > 12, 'focus seems stuck: ' + names.join(' | '));
    await ctx.close();
  });
}

test('a11y: a catch with the keyboard alone: it announces itself, Kill it is reachable and works, the result is said', async () => {
  const { page, ctx, settle } = await open('home=protected&motion=1');
  await page.evaluate(() => window.__abaDev.catchNow('frozen-sent'));
  await page.evaluate(() => window.__aba.present(window.__abaDev.state().snap.waiting[0].id));
  await settle(9, 22);
  await page.waitForFunction(() => document.querySelector('#announce').textContent.length > 0);
  assert.match(await page.locator('#announce').textContent(), /ABA caught NitroGen-Free\.exe and froze it/);
  assert.equal(await page.locator('#announce').getAttribute('role'), 'alert');
  assert.equal(await page.evaluate(() => document.activeElement && document.activeElement.tagName), 'H1', 'focus moves to the catch heading');
  let hit = '';
  for (let i = 0; i < 12 && !hit; i++) { await page.keyboard.press('Tab'); const f = await focused(page); if (/^Kill it/.test(f.what)) hit = f.what; }
  assert.ok(hit, 'Tab reaches Kill it');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('#caught .c-result').dataset.kind === 'ok', null, { timeout: 10000 });
  assert.equal(await page.locator('#caught .c-result').getAttribute('role'), 'status', 'the result is a live region');
  await ctx.close();
});

test('a11y: the report and Settings by keyboard: links, tabs with arrow keys, the knob, a dialog that keeps and gives back focus', async () => {
  const { page, ctx, settle } = await open('home=frozen&screen=caught');
  // the full report link
  for (let i = 0; i < 15; i++) { await page.keyboard.press('Tab'); if ((await focused(page)).what.startsWith('See the full report')) break; }
  await page.keyboard.press('Enter'); await settle(9, 12);
  assert.equal(await page.evaluate(() => document.body.dataset.screen), 'report');
  // Settings: arrow keys move between tabs
  await page.evaluate(() => window.__aba.go('settings')); await settle(12, 16);
  await page.locator('#st-protection').focus();
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'st-traps');
  assert.equal(await page.locator('#st-traps').getAttribute('aria-selected'), 'true');
  await page.keyboard.press('End');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'st-display');
  // the knob: a slider
  await page.keyboard.press('Home'); await settle(16, 18);
  const dial = page.locator('#settings .dial');
  await dial.focus(); await page.keyboard.press('ArrowRight'); await page.waitForTimeout(600);
  assert.equal(await dial.getAttribute('aria-valuetext'), 'Strict');
  // a dialog: focus inside, Tab stays inside, Escape closes it and focus goes back
  await page.locator('#st-upkeep').click(); await settle(18, 22);
  const removeBtn = page.locator('#settings .s-danger .btn.kill');
  await removeBtn.focus(); await page.keyboard.press('Enter');
  await page.waitForSelector('.dlg[role=dialog]');
  for (let i = 0; i < 6; i++) { await page.keyboard.press('Tab'); assert.ok(await page.evaluate(() => !!document.activeElement.closest('.dlg')), 'focus left the dialog'); }
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('.dlg').count(), 0);
  assert.ok(await page.evaluate(() => document.activeElement.classList.contains('kill')), 'focus is back on Remove ABA…');
  await ctx.close();
});

test('a11y: Ctrl and + makes the text bigger (and remembers it), Ctrl and 0 puts it back; the screens stack instead of overlapping', async () => {
  const { page, ctx, settle } = await open('home=protected');
  await page.keyboard.press('Control+='); await page.keyboard.press('Control+='); await page.keyboard.press('Control+='); await page.keyboard.press('Control+=');
  await page.waitForFunction(() => window.__abaDev.state().prefs.zoom === 200);
  assert.ok(await page.evaluate(() => document.body.classList.contains('narrow')));
  await settle(9, 12);
  for (const s of ['home', 'caught', 'history', 'baits', 'trusted', 'settings', 'catalog']) {
    await page.evaluate(x => window.__aba.go(x), s); await settle(12, 15);
    const over = await page.evaluate(() => { const s = document.querySelector('.screen.on'); return s.scrollWidth - s.clientWidth; });
    assert.ok(over <= 2, `${s} scrolls sideways at 200 % (${over}px)`);
  }
  await page.keyboard.press('Control+0');
  await page.waitForFunction(() => window.__abaDev.state().prefs.zoom === 100);
  assert.ok(await page.evaluate(() => !document.body.classList.contains('narrow')));
  await ctx.close();
});

for (const lang of ['en', 'de']) {
  test(`a11y: 200 % text in ${lang}: nothing runs out of its box on the main screens`, async () => {
    for (const name of ['home', 'caught', 'set-protection', 'set-display', 'baits']) {
      const { page, ctx } = await openScreen(browser, srv.url, name, lang, 'light', { extra: 'zoom=200' });
      const issues = (await overflowCheck(page)).filter(i => i.what !== 'ellipsis' && i.what !== 'outside');
      if (OUT) await page.screenshot({ path: path.join(OUT, `zoom200-${name}-${lang}.png`) });
      await ctx.close();
      assert.deepEqual(issues, [], name);
    }
  });
}

test('a11y: Windows High Contrast: the headings stay visible, buttons and switches show their state with system colours', async () => {
  for (const theme of ['dark', 'light']) {
    const { page, ctx, settle } = await open('home=frozen&screen=caught', { theme, forcedColors: 'active' });
    await settle(9, 12);
    const h1 = await page.evaluate(() => { const cs = getComputedStyle(document.querySelector('#caught h1')); return { fill: cs.webkitTextFillColor, color: cs.color, bg: cs.backgroundImage }; });
    assert.notEqual(h1.fill, 'rgba(0, 0, 0, 0)', 'the heading is see-through in forced colours');
    assert.equal(h1.bg, 'none');
    if (OUT) await page.screenshot({ path: path.join(OUT, `forced-colors-caught-${theme}.png`) });
    await page.evaluate(() => window.__aba.go('settings')); await settle(12, 15);
    await page.evaluate(() => window.__aba.screens.settings.tab('traps')); await settle(15, 18);
    const tog = await page.evaluate(() => { const on = document.querySelector('#settings .trap .tog.on'); return on ? getComputedStyle(on).backgroundColor : ''; });
    assert.ok(tog && tog !== 'rgba(0, 0, 0, 0)', 'a switch that is on shows it');
    if (OUT) await page.screenshot({ path: path.join(OUT, `forced-colors-traps-${theme}.png`) });
    await ctx.close();
  }
});

test('a11y: the 3D scene is hidden from screen readers and said in words instead; the page says its language', async () => {
  const { page, ctx } = await open('home=frozen&screen=home');
  assert.equal(await page.locator('#gl').getAttribute('aria-hidden'), 'true');
  assert.match(await page.locator('#sceneSum').textContent(), /The bait web: 14 baits, 14 in place\. NitroGen-Free\.exe is frozen in ice on it\./);
  assert.equal(await page.evaluate(() => document.documentElement.lang), 'en');
  await ctx.close();
  const o = await open('home=protected&lang=fr');
  assert.equal(await o.page.evaluate(() => document.documentElement.lang), 'fr');
  assert.match(await o.page.locator('#sceneSum').textContent(), /La toile d’appâts/);
  await o.ctx.close();
});

test('a11y: reduced motion: the scene is drawn still and nothing animates in', async () => {
  const { page, ctx } = await open('home=protected&reduced=1', { reducedMotion: 'reduce' });
  assert.equal(await page.evaluate(() => document.documentElement.dataset.still), '1');
  await ctx.close();
});
