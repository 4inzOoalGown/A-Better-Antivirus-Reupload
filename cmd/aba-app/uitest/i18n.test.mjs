// The app's languages and themes: it follows the system unless Settings ›
// Display says otherwise, keeps what was picked, writes numbers and dates
// the language's way, and every screen in every language shows words (no
// message keys) that fit their boxes. (The catalogs themselves are checked
// in Go: ../i18n_test.go.)
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { start } from './server.mjs';
import { SCREENS, LANGS, openScreen, overflowCheck } from './matrix.mjs';

let srv, browser;
before(async () => {
  srv = await start(0);
  browser = await chromium.launch({ channel: process.env.CHANNEL || undefined, headless: true, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
});
after(async () => { await browser.close(); await srv.close(); });

async function open(query, { locale = 'en-US', theme = 'dark' } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale, colorScheme: theme });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.goto(srv.url + '?manual=1&fast=1&' + query);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  const settle = (a = 0, b = 9) => page.evaluate(([x, y]) => { for (let t = x; t <= y; t += .25) window.__aba.frame(t); }, [a, b]);
  await settle();
  return { page, ctx, settle, errors };
}
const screenText = page => page.evaluate(() => document.querySelector('.screen.on').innerText);

for (const lang of LANGS) {
  test(`i18n: every screen in ${lang} shows words, not message keys, and nothing runs out of its box`, async () => {
    const problems = [];
    for (const theme of ['dark', 'light']) for (const name of Object.keys(SCREENS)) {
      const { page, ctx, errors } = await openScreen(browser, srv.url, name, lang, theme);
      const issues = (await overflowCheck(page)).filter(i => i.what === 'key' || i.what === 'clipped');
      for (const i of issues) problems.push(`${name} (${theme}): ${i.what} ${i.el || ''} "${i.text}"`);
      for (const e of errors) problems.push(`${name} (${theme}): page error ${e}`);
      await ctx.close();
    }
    assert.deepEqual(problems, []);
  });
}

test('i18n: the app speaks the system’s language when it has it, English when it doesn’t', async () => {
  for (const [locale, want] of [['de-DE', 'Geschützt'], ['pt-PT', 'Protegido'], ['es-MX', 'Protegido'], ['fr-CA', 'Protégé'], ['ja-JP', 'Protected']]) {
    const { page, ctx } = await open('home=protected', { locale });
    assert.match(await screenText(page), new RegExp('^' + want), locale);
    await ctx.close();
  }
});

test('i18n: numbers, dates and plurals the language’s way', async () => {
  const de = await open('home=frozen&screen=caught&lang=de');
  assert.match(await screenText(de.page), /0,12 s später eingefroren/);
  await de.ctx.close();
  const fr = await open('home=frozen&screen=history&lang=fr');
  const t = await screenText(fr.page);
  assert.match(t, /\b(janv|févr|mars|avr|mai|juin|juil|août|sept|oct|nov|déc)/, 'French month names');
  assert.match(t, /noté discrètement|notés discrètement/);
  await fr.ctx.close();
  const pt = await open('home=protected&lang=pt-BR');
  assert.match(await screenText(pt.page), /14 iscas armadas\. Tudo tranquilo há 8 dias\./);
  await pt.ctx.close();
  // French plural: 0 and 1 are both "one"
  const fr2 = await open('home=protected&screen=baits&lang=fr');
  assert.match(await screenText(fr2.page), /Touché une fois/);
  await fr2.ctx.close();
});

test('i18n: Settings › Display: another language reloads the window in it, back on that tab, and it’s kept', async () => {
  const { page, ctx, settle } = await open('home=protected&screen=settings');
  await page.evaluate(() => window.__aba.screens.settings.tab('display')); await settle(9, 12);
  await Promise.all([page.waitForEvent('load'), page.locator('#settings .dp-lang button[data-v=de]').click()]);
  await page.waitForFunction(() => window.__abaReady === true);
  await page.evaluate(() => { for (let t = 0; t <= 9; t += .25) window.__aba.frame(t); });
  assert.equal(await page.evaluate(() => document.documentElement.lang), 'de');
  assert.equal(await page.evaluate(() => document.body.dataset.screen), 'settings');
  assert.equal(await page.locator('#st-display').getAttribute('aria-selected'), 'true');
  assert.match(await page.locator('#st-display').innerText(), /Anzeige/);
  const calls = await page.evaluate(() => window.__abaDev.calls.filter(c => c[0] === 'SetPrefs'));
  assert.equal(calls.length, 0, '(a fresh page after the reload)');
  await ctx.close();
});

test('i18n: the theme: the system’s unless picked; picking Light changes it at once, and keeps it', async () => {
  const { page, ctx, settle } = await open('home=protected&screen=settings', { theme: 'light' });
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'follows the system (light)');
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
  await page.evaluate(() => window.__aba.screens.settings.tab('display')); await settle(9, 12);
  await page.locator('#settings .dp-theme button[data-v=light]').click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
  assert.deepEqual(await page.evaluate(() => window.__abaDev.state().prefs), { theme: 'light', lang: 'system', zoom: 100 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForTimeout(100);
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light', 'a picked theme stays, whatever the system does');
  // the 3D icons are drawn again in the light palette
  const green = await page.evaluate(() => { const t = [...document.querySelectorAll('.tile[data-tc]')].find(x => x.dataset.tc === '--c|#6ee7a0'); return t && t.style.getPropertyValue('--c'); });
  assert.equal(green, '#23955a', 'a green tile is drawn in the light palette');
  await ctx.close();
});

test('i18n: in another language ABA’s English (the report, the CLI’s reasons) is marked as English for screen readers', async () => {
  const { page, ctx } = await open('home=frozen&screen=report&lang=es');
  await page.evaluate(() => window.__aba.revealAll());
  const en = await page.evaluate(() => [...document.querySelectorAll('#report [lang=en]')].length);
  assert.ok(en > 3, 'English parts carry lang="en"');
  assert.match(await screenText(page), /ABA redacta sus informes en inglés\./);
  await ctx.close();
});
