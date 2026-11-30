// UI tests for the "What's new" card (internal/whatsnew): the first time the
// app opens after an update from the terminal-only ABA. The same rules as
// ui.test.mjs: the real page, the app's CSP, the mock bridge, and any console
// error, CSP violation, dialog or request leaving the app fails.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { start, FIXTURES } from './server.mjs';

const items = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'whatsnew.json'), 'utf8'));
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
  let t = 0;
  const settle = async (secs = 9) => {
    await page.evaluate(([a, b]) => { for (let x = a; x <= b; x += .25) window.__aba.frame(x); }, [t, t + secs]); t += secs;
    await page.evaluate(() => new Promise(r => requestAnimationFrame(() => setTimeout(r, 60))));
  };
  await settle();
  const done = async () => {
    const v = await page.evaluate(() => window.__aba.violations.map(x => x.directive + ' ' + x.blocked));
    const errs = await page.evaluate(() => window.__abaErrors);
    await ctx.close();
    assert.deepEqual([...problems, ...v.map(x => 'CSP: ' + x), ...errs.map(x => 'error: ' + x)], [], 'the page had problems');
  };
  const calls = names => page.evaluate(n => window.__abaDev.calls.filter(c => n.includes(c[0])).map(c => c.filter(Boolean).join(' ')), names);
  const card = () => page.locator('#whatsnew .wn-card');
  const shown = async () => { await page.waitForSelector('#whatsnew:not([hidden]) .wn-card', { timeout: 5000 }); await settle(3); };
  const step = () => page.evaluate(() => document.querySelector('#whatsnew').dataset.step);
  const click = async name => { await card().getByRole('button', { name, exact: true }).click(); await page.waitForTimeout(80); await settle(3); };
  return { page, settle, done, calls, card, shown, step, click };
}

test('whats-new: the fixture is the owner’s card (app, NetShield with malware and ads ticked, ransomware undo told about)', () => {
  assert.deepEqual(items.map(i => i.id), ['app', 'netshield', 'undo']);
  // Ransomware undo: never turned on from the card; its button opens Settings › Undo.
  assert.equal(items[2].action, undefined);
  assert.deepEqual(items[2].open, { screen: 'settings', tab: 'undo', label: 'Open Settings › Undo' });
  const ns = items[1].action;
  assert.equal(ns.kind, 'netshield-list'); assert.equal(ns.arg, 'on');
  assert.deepEqual(ns.choices.map(c => [c.id, c.on]), [['malware', true], ['ads', true]]);
});

test('whats-new: after an update, the card walks through the app and NetShield; Turn on turns on the ticked lists', async () => {
  const o = await open('whatsnew=1');
  await o.shown();
  assert.equal(await o.step(), 'app');
  const t1 = await o.card().innerText();
  assert.match(t1, /1 of 4[\s\S]*ABA has an app now[\s\S]*Home[\s\S]*History[\s\S]*Baits[\s\S]*Settings/);
  assert.equal(await o.page.locator('#whatsnew .wn-points li').count(), 4);
  assert.ok(await o.page.evaluate(() => document.querySelector('#rail').inert && document.querySelector('#stage').inert), 'the app behind is out of reach');
  assert.deepEqual(await o.calls(['WhatsNewSeen']), ['WhatsNewSeen app'], 'shown = seen');
  await o.click('Next');
  assert.equal(await o.step(), 'netshield');
  const t2 = await o.card().innerText();
  assert.match(t2, /2 of 4[\s\S]*New: NetShield[\s\S]*Block bad sites[\s\S]*Malware[\s\S]*Ads[\s\S]*More lists/i);
  assert.equal(await o.page.locator('#whatsnew .wn-choices .tick[aria-checked=true]').count(), 2, 'malware and ads ticked');
  assert.deepEqual(await o.calls(['Act']), [], 'nothing turned on by showing it');
  await o.click('Turn on');
  assert.deepEqual(await o.calls(['Act']), ['Act netshield-list malware on', 'Act netshield-list ads on']);
  assert.equal(await o.step(), 'undo');
  assert.match(await o.card().innerText(), /3 of 4[\s\S]*ransomware undo[\s\S]*Get your files back after ransomware[\s\S]*turn it on in Settings › Undo if you want it[\s\S]*at most 3% of the disk/i);
  assert.equal(await o.card().getByRole('button', { name: 'Turn on', exact: true }).count(), 0, 'no Turn on for undo');
  await o.click('Not now');
  assert.equal(await o.step(), 'done');
  assert.match(await o.card().innerText(), /4 of 4[\s\S]*up to date[\s\S]*NetShield is on: malware and ads\./i);
  assert.ok(!/ransomware undo is on/i.test(await o.card().innerText()));
  assert.equal((await o.page.evaluate(() => window.__abaDev.state().settings.undo)).on, false);
  assert.deepEqual((await o.calls(['Act'])).filter(c => /undo/.test(c)), [], 'undo never turned on from the card');
  const ns = await o.page.evaluate(() => window.__abaDev.state().settings.netshield);
  assert.ok(ns.on && ns.lists.find(l => l.id === 'malware').on && ns.lists.find(l => l.id === 'ads').on && !ns.lists.find(l => l.id === 'adult').on);
  await o.click('Done');
  await o.page.waitForSelector('#whatsnew[hidden]', { state: 'attached' });
  assert.ok(!(await o.page.evaluate(() => document.querySelector('#rail').inert)), 'the app is back');
  assert.deepEqual(await o.page.evaluate(() => window.__abaDev.state().newsSeen), ['app', 'netshield', 'undo']);
  // Opened again: nothing.
  assert.deepEqual((await o.page.evaluate(() => window.go.main.API.Info())).whatsNew, []);
  await o.done();
});

test('whats-new: ransomware undo is only told about; its one button opens Settings › Undo, and nothing turns on', async () => {
  const o = await open('whatsnew=undo');
  await o.shown();
  assert.equal(await o.step(), 'undo');
  assert.match(await o.card().innerText(), /1 of 2[\s\S]*It’s off: it uses disk space/);
  await o.click('Open Settings › Undo');
  await o.page.waitForSelector('#whatsnew[hidden]', { state: 'attached' });
  await o.settle(3);
  assert.equal(await o.page.evaluate(() => document.body.dataset.screen), 'settings');
  assert.equal(await o.page.evaluate(() => document.querySelector('#settings [data-tab=undo][aria-selected=true]') !== null), true, 'on the Undo tab');
  assert.deepEqual(await o.calls(['Act']), [], 'nothing turned on');
  assert.equal((await o.page.evaluate(() => window.__abaDev.state().settings.undo)).on, false);
  assert.deepEqual(await o.page.evaluate(() => window.__abaDev.state().newsSeen), ['undo']);
  await o.done();
});

test('whats-new: Not now turns nothing on and is remembered', async () => {
  const o = await open('whatsnew=1');
  await o.shown();
  await o.click('Next');
  await o.click('Not now');
  await o.click('Not now');
  assert.deepEqual(await o.calls(['Act']), []);
  assert.match(await o.card().innerText(), /Nothing was changed/);
  assert.equal((await o.page.evaluate(() => window.__abaDev.state().settings.netshield)).on, false);
  await o.click('Done');
  assert.deepEqual(await o.page.evaluate(() => window.__abaDev.state().newsSeen), ['app', 'netshield', 'undo']);
  assert.deepEqual((await o.page.evaluate(() => window.go.main.API.Info())).whatsNew, []);
  await o.done();
});

test('whats-new: only the lists left ticked turn on; none ticked, no Turn on', async () => {
  const o = await open('whatsnew=netshield');
  await o.shown();
  assert.match(await o.card().innerText(), /1 of 2/);
  await o.page.getByRole('checkbox', { name: 'Ads & trackers' }).click();
  await o.click('Turn on');
  assert.deepEqual(await o.calls(['Act']), ['Act netshield-list malware on']);
  await o.done();

  const p = await open('whatsnew=netshield');
  await p.shown();
  for (const n of ['Ads & trackers', 'Malware, phishing & scams']) await p.page.getByRole('checkbox', { name: n }).click();
  assert.ok(await p.card().getByRole('button', { name: 'Turn on', exact: true }).isDisabled());
  await p.done();
});

test('whats-new: a Turn on that fails says so and stays on its step', async () => {
  const o = await open('whatsnew=netshield&fail=netshield-list');
  await o.shown();
  await o.click('Turn on');
  await o.page.waitForFunction(() => [...document.querySelectorAll('.toast.bad')].some(t => /denied/.test(t.textContent)));
  assert.equal(await o.step(), 'netshield');
  await o.click('Not now');
  assert.equal(await o.step(), 'done');
  await o.done();
});

test('whats-new: Escape (or the close button) dismisses it for good', async () => {
  const o = await open('whatsnew=1');
  await o.shown();
  await o.page.keyboard.press('Escape');
  await o.page.waitForSelector('#whatsnew[hidden]', { state: 'attached' });
  assert.deepEqual(await o.page.evaluate(() => window.__abaDev.state().newsSeen), ['app', 'netshield', 'undo']);
  assert.deepEqual(await o.calls(['Act']), []);
  await o.done();

  const p = await open('whatsnew=1');
  await p.shown();
  await p.card().getByRole('button', { name: 'Close' }).click();
  await p.page.waitForSelector('#whatsnew[hidden]', { state: 'attached' });
  await p.done();
});

test('whats-new: a first install gets the welcome tour only, never this card as well', async () => {
  const o = await open('welcome=1&whatsnew=1');
  await o.page.waitForSelector('#welcome:not([hidden])');
  await o.page.waitForTimeout(1200);
  assert.ok(await o.page.locator('#whatsnew').isHidden());
  assert.deepEqual((await o.page.evaluate(() => window.go.main.API.Info())).whatsNew, []);
  await o.done();
});

test('whats-new: opened on a catch, the card waits until you leave it', async () => {
  const o = await open('whatsnew=1&home=frozen&open=1&alert=frozen-sent');
  await o.page.waitForTimeout(1200);
  assert.ok(await o.page.locator('#whatsnew').isHidden(), 'not over a catch');
  await o.page.evaluate(() => window.__aba.go('history'));
  await o.page.waitForTimeout(150);
  // (a catch still waiting for an answer keeps it back: Home shows it)
  assert.ok(await o.page.locator('#whatsnew').isHidden());
  // answered: the next screen brings it
  const r = await o.page.evaluate(() => window.__aba.app.answer(window.__aba.S.alert, 'kill'));
  assert.ok(r.ok);
  await o.page.evaluate(() => window.__aba.go('home'));
  await o.shown();
  assert.equal(await o.step(), 'app');
  await o.done();
});

test('whats-new: fits a small window', async () => {
  const o = await open('whatsnew=1', { width: 1024, height: 640 });
  await o.shown();
  const r = await o.page.evaluate(() => { const b = document.querySelector('#whatsnew .wn-card').getBoundingClientRect(); return [b.top, b.bottom, b.left, b.right, innerWidth, innerHeight]; });
  assert.ok(r[0] >= 0 && r[1] <= r[5] && r[2] >= 0 && r[3] <= r[4], 'card inside the window: ' + r);
  await o.done();
});

test('whats-new: on a Mac and on Linux, the same card in their words', async () => {
  for (const [os, word] of [['darwin', 'Mac'], ['linux', 'computer']]) {
    const o = await open('whatsnew=1&os=' + os);
    await o.shown();
    await o.click('Next');
    const t = await o.card().innerText();
    assert.match(t, new RegExp('every app on this ' + word));
    assert.doesNotMatch(t, /\bPC\b/);
    await o.click('Turn on');
    assert.deepEqual(await o.calls(['Act']), ['Act netshield-list malware on', 'Act netshield-list ads on']);
    await o.done();
  }
});
