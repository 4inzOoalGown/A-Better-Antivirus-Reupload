// UI tests for the app's extras: Home's 30-day chart, ticks on "Do these
// now", "Shut down this webhook" and "Report this bot", "Replant", and the
// weekly phone summary. Same rules as ui.test.mjs: the real page, the app's
// CSP, the mock bridge; any console error, CSP violation, dialog or request
// leaving the app fails.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { start, FIXTURES } from './server.mjs';

const fx = name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name + '.json'), 'utf8'));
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
  const acts = () => page.evaluate(() => window.__abaDev.calls.filter(c => c[0] === 'Act').map(c => c.slice(1)));
  const dlg = () => page.locator('#overlay .dlg');
  return { page, settle, done, acts, dlg };
}

/* ---------------- Home: bait touches, last 30 days ---------------- */

test('chart: 30 days, a diamond per catch, a tooltip per day; a diamond opens its report', async () => {
  const snap = fx('home-protected');
  const o = await open('home=protected');
  const { page } = o;
  const panel = page.locator('#home .h-activity');
  await panel.waitFor();
  assert.equal(await panel.locator('h3').textContent(), 'Bait touches, last 30 days');
  assert.ok(await page.locator('#home .tch-line').count() === 1, 'the line');
  assert.equal(await page.locator('#home .tch-m').count(), snap.touches.catches.length);
  assert.equal(await page.locator('#home .tch-axis span').last().textContent(), 'Today');
  assert.match(await page.locator('#home .tch-plot').getAttribute('aria-label'), new RegExp(`${snap.touches.total} touches, ${snap.touches.quiet} of them harmless, 3 catches`));
  assert.equal(await page.locator('#home .rq').isVisible(), false, 'the list gives way to the chart');
  // the pointer over the last day: today's tooltip
  const box = await page.locator('#home .tch-plot').boundingBox();
  await page.mouse.move(box.x + box.width - 3, box.y + box.height / 2);
  const tip = page.locator('#home .tch-tip');
  await tip.waitFor({ state: 'visible' });
  assert.match(await tip.textContent(), /^Today/);
  // a catch: the diamond's label says what, the tooltip too; a click opens it
  const m = page.locator('#home .tch-m').last();
  assert.match(await m.getAttribute('aria-label'), /Hidden miner killed\. Open it\./);
  await m.focus();
  assert.match(await tip.textContent(), /Hidden miner killed/);
  await m.click(); await o.settle(4);
  assert.ok(await page.evaluate(() => window.__abaDev.calls.some(c => c[0] === 'Alert' && c[1] === '20261119-031244-0b9d')), 'opened the miner');
  await o.done();
});

test('chart: just installed: today as a dot, the days before marked "Before ABA"', async () => {
  const o = await open('home=protected&empty=1');
  const { page } = o;
  await page.locator('#home .tch').waitFor();
  assert.equal(await page.locator('#home .tch-bef').textContent(), 'Before ABA');
  assert.equal(await page.locator('#home .tch-line').count(), 1, 'three days: a line');
  await o.done();
});

test('chart: an older service without the activity log: the harmless touches as a list, as before', async () => {
  const o = await open('home=protected&notouch=1');
  const { page } = o;
  await page.locator('#home .h-activity').waitFor();
  assert.equal(await page.locator('#home .h-activity h3').textContent(), 'Lately at the baits');
  assert.equal(await page.locator('#home .tch').isVisible(), false);
  assert.equal(await page.locator('#home .tch-legend').isVisible(), false);
  assert.ok(await page.locator('#home .rq-i').count() > 0);
  await o.done();
});

/* ---------------- the report: ticks ---------------- */

test('ticks: "1 of 2 done" from the alert; a tick is saved through ABA and stays; undone the same way', async () => {
  const a = fx('alert-cannot-tell');
  const o = await open('home=protected&alert=cannot-tell&screen=report');
  const { page } = o;
  const count = page.locator('#report .td-count');
  await count.waitFor();
  assert.equal(await count.textContent(), '1 of 2 done');
  const ticks = page.locator('#report .r-todo [role=checkbox]');
  assert.equal(await ticks.count(), 2);
  assert.equal(await ticks.nth(0).getAttribute('aria-checked'), 'true');
  await ticks.nth(1).click(); await o.settle(2);
  assert.equal(await count.textContent(), '2 of 2 done');
  assert.deepEqual((await o.acts()).at(-1), ['step-done', a.id, a.todo.steps[1].id]);
  // the page asked for the alert again: the tick is ABA's, not the page's
  await ticks.nth(1).waitFor();
  assert.equal(await page.locator('#report .r-todo [role=checkbox]').nth(1).getAttribute('aria-checked'), 'true');
  await page.keyboard.press('Shift+Tab'); // (keyboard: it's a button)
  await page.locator('#report .r-todo [role=checkbox]').nth(0).focus();
  await page.keyboard.press('Space'); await o.settle(2);
  assert.deepEqual((await o.acts()).at(-1), ['step-undo', a.id, a.todo.steps[0].id]);
  assert.equal(await count.textContent(), '1 of 2 done');
  await o.done();
});

test('ticks: when ABA says no, the tick goes back and says why', async () => {
  const o = await open('home=protected&alert=cannot-tell&screen=report&fail=step-done');
  const { page } = o;
  const second = page.locator('#report .r-todo [role=checkbox]').nth(1);
  await second.click(); await o.settle(2);
  assert.equal(await second.getAttribute('aria-checked'), 'false');
  assert.equal(await page.locator('#report .td-count').textContent(), '1 of 2 done');
  assert.match(await page.locator('#toasts .toast.bad').last().textContent(), /access is denied/);
  await o.done();
});

/* ---------------- the report: Shut down this webhook ---------------- */

test('webhook: asked first, then shut down by its number (never its address); the card says it is gone', async () => {
  const a = fx('alert-frozen-sent');
  const hook = a.report.addresses.find(x => x.kind === 'discord-webhook');
  assert.equal(hook.action, 'shutdown');
  const o = await open('home=frozen&screen=report');
  const { page } = o;
  const card = page.locator('#report .r-hook');
  assert.match(await card.textContent(), /Shutting it down stops it for everyone this thief is stealing from\./);
  await card.getByRole('button', { name: 'Shut down this webhook' }).click(); await o.settle(1);
  assert.match(await o.dlg().textContent(), /Shut down this webhook\?.*nothing of yours/s);
  assert.equal((await o.acts()).filter(x => x[0] === 'webhook-delete').length, 0, 'nothing before the yes');
  await o.dlg().getByRole('button', { name: 'Shut it down' }).click(); await o.settle(3);
  const sent = (await o.acts()).filter(x => x[0] === 'webhook-delete');
  assert.deepEqual(sent, [['webhook-delete', a.id, String(hook.n)]]);
  assert.ok(!JSON.stringify(sent).includes('discord.com'), 'the address never goes back');
  await card.locator('.td-state.good').waitFor();
  assert.match(await card.locator('.td-state').textContent(), /Shut down.*Discord took the webhook down/s);
  assert.equal(await card.getByRole('button', { name: /Shut down/ }).count(), 0, 'nothing more to do');
  assert.equal(await card.locator('.url.struck').count(), 1);
  assert.equal(await card.getByRole('button', { name: 'Copy' }).first().isVisible(), true, 'Copy stays');
  await o.done();
});

test('webhook: cancelled, nothing is sent', async () => {
  const o = await open('home=frozen&screen=report');
  const { page } = o;
  await page.locator('#report .r-hook').getByRole('button', { name: 'Shut down this webhook' }).click(); await o.settle(1);
  await o.dlg().getByRole('button', { name: 'Cancel' }).click(); await o.settle(1);
  assert.equal((await o.acts()).filter(x => x[0] === 'webhook-delete').length, 0);
  await o.done();
});

for (const [state, word, again] of [['already-gone', 'Already gone', false], ['failed', "Couldn't shut it down", true], ['rate-limited', 'Discord asked to wait', true]]) {
  test(`webhook: ${state}: the card says so${again ? ', and offers to try again' : ''}`, async () => {
    const o = await open('home=frozen&screen=report&takedown=' + state);
    const { page } = o;
    const card = page.locator('#report .r-hook');
    await card.getByRole('button', { name: 'Shut down this webhook' }).click(); await o.settle(1);
    await o.dlg().getByRole('button', { name: 'Shut it down' }).click(); await o.settle(3);
    await card.locator('.td-state').waitFor();
    assert.match(await card.locator('.td-state b').textContent(), new RegExp(word));
    const retry = card.getByRole('button', { name: 'Try again' });
    assert.equal(await retry.count(), again ? 1 : 0);
    if (state === 'rate-limited') assert.equal(await retry.isDisabled(), true, 'not before Discord said');
    if (state === 'failed') assert.equal(await retry.isDisabled(), false);
    await o.done();
  });
}

test('webhook: already shut down (from the fixture): no button, the state and when', async () => {
  const o = await open('home=frozen&alert=frozen-nothing-sent&screen=report');
  const card = o.page.locator('#report .r-hook');
  await card.locator('.td-state.good').waitFor();
  assert.equal(await card.getByRole('button', { name: /Shut down/ }).count(), 0);
  await o.done();
});

/* ---------------- the report: Report this bot ---------------- */

test('bot: "Report this bot" writes the report to send (to Telegram, nothing of yours); Copy copies it', async () => {
  const o = await open('home=frozen&screen=report&bot=1');
  const { page } = o;
  const card = page.locator('#report .r-hook');
  const report = card.getByRole('button', { name: /^Report/ });
  assert.equal(await report.count(), 1);
  await report.click(); await o.settle(1);
  const d = o.dlg();
  assert.match(await d.locator('h2').textContent(), /Report this bot to Telegram/);
  assert.match(await d.textContent(), /abuse@telegram\.org/);
  assert.match(await d.textContent(), /logging it out only keeps it away for ten minutes/);
  const a = fx('alert-frozen-sent');
  assert.deepEqual((await o.acts()).at(-1), ['bot-report', a.id, String(a.report.addresses.length + 1)]);
  await d.locator('.bf-h').getByRole('button', { name: 'Copy it' }).click(); await o.settle(1);
  assert.match(await page.evaluate(() => window.__copied), /Bot ID: 7012345678/);
  await o.done();
});

/* ---------------- hostile strings ---------------- */

test('hostile: a webhook that isn\'t one gets no button; what Discord said is text', async () => {
  const o = await open('home=protected&alert=hostile&screen=report');
  const { page } = o;
  const card = page.locator('#report .r-hook');
  await card.waitFor();
  assert.equal(await card.getByRole('button', { name: /Shut down|Try again|Report/ }).count(), 0);
  assert.match(await card.locator('.td-state').textContent(), /<img src=x onerror=alert\(7\)>/);
  assert.equal(await page.locator('#report img').count(), 0);
  await o.done();
});

/* ---------------- Baits: Replant ---------------- */

test('replant: asked first, then Act bait-replant with the bait\'s ID', async () => {
  const o = await open('home=protected&screen=baits');
  const { page } = o;
  const btn = page.locator('#baits .b-detail').getByRole('button', { name: 'Replant' });
  assert.equal(await btn.isDisabled(), false);
  await btn.click(); await o.settle(1);
  assert.match(await o.dlg().textContent(), /new fake passwords, keys and tokens/);
  await o.dlg().getByRole('button', { name: 'Replant it' }).click(); await o.settle(3);
  assert.deepEqual((await o.acts()).filter(x => x[0] === 'bait-replant'), [['bait-replant', 'discord', '']]);
  assert.match(await page.locator('#toasts .toast').last().textContent(), /fresh fake content/);
  await o.done();
});

test('replant: a bait ABA won\'t write over: the button is off and says why', async () => {
  const o = await open('home=protected&screen=baits&noreplant=1');
  const btn = o.page.locator('#baits .b-detail').getByRole('button', { name: 'Replant' });
  assert.equal(await btn.isDisabled(), true);
  assert.match(await btn.getAttribute('title'), /changed after ABA made it/);
  await o.done();
});

/* ---------------- Settings: the weekly summary ---------------- */

test('weekly: off to start with; switched on through ABA; the phone shows what it will look like', async () => {
  assert.equal(fx('settings').phone.weekly, false, 'off by default');
  const o = await open('home=protected&screen=settings');
  const { page } = o;
  await page.getByRole('tab', { name: /Phone alerts/ }).click(); await o.settle(2);
  const sw = page.getByRole('switch', { name: 'Weekly summary on your phone' });
  assert.equal(await sw.getAttribute('aria-checked'), 'false');
  assert.equal(await page.locator('#settings .push.p3').count(), 0);
  await sw.click(); await o.settle(2);
  assert.deepEqual((await o.acts()).at(-1), ['weekly-summary', '', 'on']);
  await page.locator('#settings .push.p3').waitFor();
  assert.match(await page.locator('#settings .push.p3').textContent(), /ABA weekly summary/);
  assert.equal(await page.getByRole('switch', { name: 'Weekly summary on your phone' }).getAttribute('aria-checked'), 'true');
  await o.done();
});

test('weekly: without phone alerts it can\'t be switched on', async () => {
  const o = await open('home=protected&screen=settings&nophone=1');
  const { page } = o;
  await page.getByRole('tab', { name: /Phone alerts/ }).click(); await o.settle(2);
  const sw = page.getByRole('switch', { name: 'Weekly summary on your phone' });
  assert.equal(await sw.isDisabled(), true);
  assert.match(await page.locator('#settings .sp-weekly').textContent(), /Set up phone alerts first/);
  await o.done();
});
