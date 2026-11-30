// UI tests for NetShield (docs/netshield.md): Settings › NetShield, its
// Home capsule. The same rules as ui.test.mjs: the real page, the app's CSP,
// the mock bridge, and any console error, CSP violation, dialog or request
// leaving the app fails.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { start, FIXTURES } from './server.mjs';

const fixture = name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name + '.json'), 'utf8'));
let srv, browser;
before(async () => {
  srv = await start(0);
  browser = await chromium.launch({ channel: process.env.CHANNEL || undefined, headless: true, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
});
after(async () => { await browser.close(); await srv.close(); });

async function open(query, { width = 1440, height = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height } });
  const page = await ctx.newPage();
  const problems = [];
  page.on('console', m => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
  page.on('pageerror', e => problems.push('page error: ' + e.message));
  page.on('dialog', d => { problems.push('dialog: ' + d.message()); d.dismiss(); });
  page.on('request', r => { if (!r.url().startsWith(srv.url)) problems.push('request: ' + r.url()); });
  page.on('popup', () => problems.push('popup'));
  await page.goto(srv.url + '?manual=1&fast=1&tier=light&' + query);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  await page.evaluate(() => document.fonts.ready);
  const settle = async (from = 0, to = 9) => {
    await page.evaluate(([a, b]) => { for (let t = a; t <= b; t += .25) window.__aba.frame(t); }, [from, to]);
    await page.evaluate(() => new Promise(r => requestAnimationFrame(() => setTimeout(r, 60))));
  };
  await settle();
  const done = async () => {
    const v = await page.evaluate(() => window.__aba.violations.map(x => x.directive + ' ' + x.blocked));
    const errs = await page.evaluate(() => window.__abaErrors);
    await ctx.close();
    assert.deepEqual([...problems, ...v.map(x => 'CSP: ' + x), ...errs.map(x => 'error: ' + x)], [], 'the page had problems');
  };
  const acts = () => page.evaluate(() => window.__abaDev.calls.filter(c => c[0] === 'Act').map(c => c.slice(1)));
  const tab = async t => { await page.locator(`.s-tabs button[data-tab=${t}]`).click(); await settle(9, 11); };
  return { page, settle, done, acts, tab };
}
const text = (page, sel) => page.evaluate(s => document.querySelector(s).innerText, sel);
const toast = (page, re) => page.waitForFunction(r => [...document.querySelectorAll('.toast')].some(t => new RegExp(r).test(t.textContent)), re.source);


test('netshield: the tab shows today, lately blocked, the lists and unblocked sites', async () => {
  const o = await open('home=protected&screen=settings');
  await o.tab('netshield');
  const t = await text(o.page, '#sp-netshield');
  assert.match(t, /NetShield[\s\S]*On · filtering[\s\S]*415[\s\S]*blocked today[\s\S]*Ads & trackers[\s\S]*412/);
  assert.match(t, /connect\.facebook\.net[\s\S]*stats\.g\.doubleclick\.net/, 'newest first');
  assert.equal(await o.page.locator('.nl-puck').count(), 8);
  assert.equal(await o.page.locator('.nl-puck.on').count(), 2);
  assert.match(t, /shop\.example\.com/);
  // the expander: every list with its own switch
  assert.equal(await o.page.locator('.nl-head').getAttribute('aria-expanded'), 'false');
  await o.page.locator('.nl-head').click();
  assert.equal(await o.page.locator('.nl-head').getAttribute('aria-expanded'), 'true');
  assert.equal(await o.page.locator('.nl-all li').count(), 8);
  await o.page.locator('.nl-all li[data-list=adult] .tog').click();
  await toast(o.page, /Adult content \(NSFW\)/);
  await o.page.waitForFunction(() => document.querySelector('.nl-all li[data-list=adult]').classList.contains('on'));
  await o.page.locator('.nl-head').click();
  assert.equal(await o.page.locator('.nl-puck.on').count(), 3);
  // unblock what was blocked: the listed name, with everything under it
  await o.page.locator('.nr-list li', { hasText: 'stats.g.doubleclick.net' }).locator('.btn').click();
  await toast(o.page, /doubleclick\.net unblocked/);
  // unblock a site by hand: checked in the page first, then by ABA
  const fl = o.page.locator('.ns-allow input');
  await fl.fill('not a site'); await o.page.locator('.na-add .btn').click();
  assert.match(await text(o.page, '.ns-allow'), /isn’t a site’s name/);
  await fl.fill('https://www.example.org/page?x=1'); await o.page.locator('.na-add .btn').click();
  await o.page.waitForFunction(() => [...document.querySelectorAll('.na-list li')].some(l => l.textContent.includes('www.example.org')));
  assert.equal(await fl.inputValue(), '', 'cleared once sent');
  await o.page.locator('.na-list li', { hasText: 'shop.example.com' }).locator('.na-x').click();
  await o.page.waitForFunction(() => ![...document.querySelectorAll('.na-list li')].some(l => l.textContent.includes('shop.example.com')));
  // pause for an hour, then resume
  await o.page.locator('.nh-pb .btn', { hasText: '1 hour' }).click();
  await o.page.waitForFunction(() => /Paused until/.test(document.querySelector('.ns-hero').textContent));
  await o.page.locator('.nh-pause .btn', { hasText: 'Resume now' }).click();
  await o.page.waitForFunction(() => /On · filtering/.test(document.querySelector('.ns-hero').textContent));
  // off
  await o.page.locator('.ns-hero .tog').click();
  await o.page.waitForFunction(() => document.querySelector('.ns-lists').classList.contains('dim'));
  assert.deepEqual(await o.acts(), [
    ['netshield-list', 'adult', 'on'], ['netshield-allow', '', 'doubleclick.net'], ['netshield-allow', '', 'https://www.example.org/page?x=1'],
    ['netshield-unallow', '', 'shop.example.com'], ['netshield-pause', '', '60'], ['netshield-pause', '', 'off'], ['netshield', '', 'off']]);
  await o.done();
});

test('netshield: names from lookups stay text', async () => {
  const o = await open('home=protected&screen=settings&hostile=1');
  await o.tab('netshield');
  assert.equal(await o.page.locator('#sp-netshield img, #sp-netshield b:text("bold")').count(), 0);
  assert.match(await text(o.page, '.ns-recent'), /<img src=x onerror=alert\(6\)>\.evil\.example/);
  assert.match(await text(o.page, '.ns-allow'), /<b>bold<\/b>\.example/);
  await o.done();
});

test('netshield: Home capsule, starting, and where it does not exist', async () => {
  let o = await open('home=protected');
  assert.match(await text(o.page, '.h-shield'), /415 sites blocked today[\s\S]*412 ads · 3 malware/);
  await o.page.locator('.h-shield').click(); await o.settle(9, 11);
  assert.equal(await o.page.evaluate(() => document.body.dataset.screen), 'settings');
  assert.equal(await o.page.locator('#sp-netshield').isVisible(), true, 'opens on its tab');
  await o.done();
  o = await open('home=frozen&screen=home');
  assert.equal(await o.page.locator('.h-shield').isVisible(), false, 'Home is about the catch alone');
  await o.done();
  o = await open('home=protected&screen=settings&nsstarting=1&nsempty=1');
  await o.tab('netshield');
  assert.match(await text(o.page, '.ns-hero'), /Starting[\s\S]*block lists aren’t downloaded yet/);
  await o.done();
  o = await open('home=protected&screen=settings&nosupport=1');
  assert.equal(await o.page.locator('.s-tabs button[data-tab=netshield]').isVisible(), false);
  assert.equal(await o.page.locator('.h-shield').count() === 0 || !(await o.page.locator('.h-shield').isVisible()), true);
  await o.done();
});
