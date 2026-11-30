// UI tests for ransomware undo (docs/ransomware-undo.md): Settings › Undo,
// and the report's "Undo the damage" (the plan is a real `aba undo preview`
// from the Windows lab, testdata/undo-plan.json). Same rules as ui.test.mjs:
// the real page, the app's CSP, the mock bridge; any console error, CSP
// violation, dialog or request leaving the app fails.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { start, FIXTURES } from './server.mjs';

const plan = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'undo-plan.json'), 'utf8'));
let srv, browser;
before(async () => {
  srv = await start(0);
  browser = await chromium.launch({ channel: process.env.CHANNEL || undefined, headless: true, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
});
after(async () => { await browser.close(); await srv.close(); });

async function open(query) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const problems = [];
  page.on('console', m => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
  page.on('pageerror', e => problems.push('page error: ' + e.message));
  page.on('dialog', d => { problems.push('dialog: ' + d.message()); d.dismiss(); });
  page.on('request', r => { if (!r.url().startsWith(srv.url)) problems.push('request: ' + r.url()); });
  await page.goto(srv.url + '?manual=1&fast=1&tier=light&' + query);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  let t = 0;
  const settle = async (secs = 6) => {
    await page.evaluate(([a, b]) => { for (let x = a; x <= b; x += .25) window.__aba.frame(x); }, [t, t + secs]); t += secs;
    await page.evaluate(() => new Promise(r => requestAnimationFrame(() => setTimeout(r, 60))));
  };
  await settle(9);
  const done = async () => {
    const v = await page.evaluate(() => window.__aba.violations.map(x => x.directive + ' ' + x.blocked));
    const errs = await page.evaluate(() => window.__abaErrors);
    await ctx.close();
    assert.deepEqual([...problems, ...v.map(x => 'CSP: ' + x), ...errs.map(x => 'error: ' + x)], [], 'the page had problems');
  };
  const calls = names => page.evaluate(n => window.__abaDev.calls.filter(c => n.includes(c[0]) && (c[0] !== 'Act' || /^undo/.test(c[1]))).map(c => c.filter(Boolean).join(' ')), names);
  return { page, settle, done, calls };
}

test('undo: Settings › Undo shows the copies, the room and the settings; each change runs its action', async () => {
  const o = await open('home=protected&screen=settings&settings=undo');
  await o.page.getByRole('tab', { name: 'Undo' }).click();
  await o.settle(3);
  const pane = o.page.locator('#sp-undo');
  const text = await pane.innerText();
  assert.match(text, /Ransomware undo[\s\S]*3[\s\S]*3 copies/);
  assert.match(text, /2 copies are kept longer for a catch/);
  assert.match(text, /All shadow copies take 4\.0 GB of at most 47\.6 GB/);
  assert.match(text, /Every 4 hours, kept 3 days, at most 3% of the disk/);
  assert.match(text, /Disk space at most\s*2%\s*3%\s*5%/i, 'the caps offered: 2, 3, 5%');
  assert.equal(await pane.getByRole('radio', { name: '3%' }).getAttribute('aria-checked'), 'true', '3% is the default');
  await pane.getByRole('radio', { name: '8 hours' }).click();
  await pane.getByRole('radio', { name: '7 days' }).click();
  await pane.getByRole('radio', { name: '5%' }).click();
  await pane.getByRole('button', { name: 'Take a copy now' }).click();
  await o.page.waitForFunction(() => window.__abaDev.calls.some(c => c[1] === 'undo-now'));
  assert.deepEqual(await o.calls(['Act']), ['Act undo-every 8', 'Act undo-keep 7', 'Act undo-cap 5', 'Act undo-now']);
  await o.done();
});

test('undo: a cap chosen before 3% was the default (10%) shows as one more choice, ticked, until another is picked', async () => {
  const o = await open('home=protected&screen=settings&settings=undo&undocap=10');
  await o.page.getByRole('tab', { name: 'Undo' }).click();
  await o.settle(3);
  const pane = o.page.locator('#sp-undo');
  assert.match(await pane.innerText(), /at most 10% of the disk/);
  const earlier = pane.getByRole('radio', { name: '10% (your earlier choice)' });
  assert.equal(await earlier.getAttribute('aria-checked'), 'true');
  await earlier.click();
  assert.deepEqual(await o.calls(['Act']), [], 'picking it again changes nothing');
  await pane.getByRole('radio', { name: '3%' }).click();
  await o.page.waitForFunction(() => window.__abaDev.calls.some(c => c[1] === 'undo-cap'));
  assert.deepEqual(await o.calls(['Act']), ['Act undo-cap 3']);
  await o.settle(3);
  assert.equal(await pane.getByRole('radio', { name: '10% (your earlier choice)' }).count(), 0, 'gone once another is picked');
  assert.equal(await pane.getByRole('radio', { name: '3%' }).getAttribute('aria-checked'), 'true');
  await o.done();
});

test('undo: turning it off asks first (only ABA’s copies go), and Cancel changes nothing', async () => {
  const o = await open('home=protected&screen=settings&settings=undo');
  await o.page.getByRole('tab', { name: 'Undo' }).click();
  await o.settle(3);
  const sw = o.page.locator('#sp-undo').getByRole('switch', { name: 'Ransomware undo' });
  await sw.click();
  const dlg = o.page.getByRole('dialog');
  assert.match(await dlg.innerText(), /Turn ransomware undo off\?[\s\S]*left to age out[\s\S]*System Restore points/);
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  assert.deepEqual(await o.calls(['Act']), []);
  await sw.click();
  await o.page.getByRole('dialog').getByRole('button', { name: 'Turn it off' }).click();
  await o.page.waitForFunction(() => window.__abaDev.state().settings.undo.on === false);
  assert.deepEqual(await o.calls(['Act']), ['Act undo off']);
  await o.done();
});

test('undo: off, the switch turns it on (consent is that click); not available, the tab is gone', async () => {
  const o = await open('home=protected&screen=settings');
  await o.page.getByRole('tab', { name: 'Undo' }).click();
  await o.settle(3);
  assert.match(await o.page.locator('#sp-undo').innerText(), /Off[\s\S]*Uses some disk space\. Off until you turn it on/);
  await o.page.locator('#sp-undo').getByRole('switch', { name: 'Ransomware undo' }).click();
  await o.page.waitForFunction(() => window.__abaDev.state().settings.undo.on === true);
  assert.deepEqual(await o.calls(['Act']), ['Act undo on']);
  await o.done();

  const p = await open('home=protected&screen=settings&noundo=1');
  assert.equal(await p.page.getByRole('tab', { name: 'Undo' }).isVisible(), false);
  await p.done();
});

test('undo: after a ransomware catch, the report previews what it changed, then restores it', async () => {
  const o = await open('home=protected&alert=ransomware&screen=caught&settings=undo');
  await o.page.getByRole('button', { name: 'Undo the damage' }).click();
  await o.settle(4);
  const panel = o.page.locator('.r-undo');
  assert.match(await panel.innerText(), /Undo the damage[\s\S]*Nothing changes until you choose to restore/);
  assert.deepEqual(await o.calls(['Act']), [], 'nothing runs by itself');
  await panel.getByRole('button', { name: 'See what can be restored' }).click();
  await panel.getByRole('button', { name: 'Restore these files' }).waitFor();
  const t = await panel.innerText();
  assert.match(t, new RegExp(`${plan.counts.restore} files to restore`));
  for (const it of plan.restore.slice(0, 3)) assert.ok(t.includes(it.path), it.path);
  assert.match(t, /New files that appeared while it ran \(5\)/i);
  assert.match(t, /HOW_TO_RESTORE_SIM\.txt/);
  await panel.getByRole('button', { name: 'Restore these files' }).click();
  const dlg = o.page.getByRole('dialog');
  assert.match(await dlg.innerText(), /Restore 12 files\?[\s\S]*\(damaged copy\)[\s\S]*Nothing is overwritten/);
  await dlg.getByRole('button', { name: 'Restore them' }).click();
  await o.page.waitForFunction(() => /Restored 12 files\./.test(document.querySelector('.r-undo')?.innerText || ''));
  assert.deepEqual(await o.calls(['Act']), ['Act undo-preview 20261127-134109-5e21', 'Act undo-restore 20261127-134109-5e21 ' + plan.digest]);
  await o.done();
});

test('undo: "Also restore these" sends unsure; a path a program chose is shown as text', async () => {
  const o = await open('home=protected&alert=ransomware&screen=report&settings=undo&hostile=1');
  const panel = o.page.locator('.r-undo');
  await panel.getByRole('button', { name: 'See what can be restored' }).click();
  await panel.getByRole('button', { name: 'Restore these files' }).waitFor();
  assert.ok((await panel.innerText()).includes('<img src=x onerror=alert(7)>.docx'), 'the name is text');
  assert.equal(await o.page.locator('.r-undo img').count(), 0, 'no element made from it');
  await panel.getByRole('checkbox', { name: 'Also restore these' }).click();
  await panel.getByRole('button', { name: 'Restore these files' }).click();
  await o.page.getByRole('dialog').getByRole('button', { name: 'Restore them' }).click();
  await o.page.waitForFunction(() => /Restored 13 files\./.test(document.querySelector('.r-undo')?.innerText || ''));
  assert.deepEqual((await o.calls(['Act'])).slice(-1), ['Act undo-restore 20261127-134109-5e21 ' + plan.digest + ',unsure']);
  await o.done();
});

test('undo: never in the welcome tour; an old install that left "undo" to ask gets no tour and no nudge for it', async () => {
  // A fresh Setup: every step, none of them ransomware undo, and nothing turns it on.
  const o = await open('home=protected&welcome=1');
  await o.page.waitForSelector('#welcome:not([hidden])');
  const steps = [];
  for (let k = 0; k < 10; k++) {
    const step = await o.page.evaluate(() => document.querySelector('#welcome').dataset.step);
    if (steps.at(-1) === step) break;
    steps.push(step);
    if (step === 'test') break;
    await o.page.locator('#welcome .wl-foot .btn.primary').click(); await o.page.waitForTimeout(250); await o.settle(2);
  }
  assert.ok(steps.includes('shield') && steps.includes('test'), 'walked the whole tour: ' + steps);
  assert.ok(!steps.includes('undo'), 'no undo step: ' + steps);
  assert.ok(!/Undo ransomware/.test(await o.page.locator('#welcome').innerText()));
  assert.deepEqual(await o.calls(['Act']), [], 'undo never turned on by the tour');
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().settings.undo.on), false);
  await o.done();

  // An install whose welcome-tour.json still lists "undo" (internal/tour drops it): nothing to ask.
  const p = await open('home=protected&tour=undo');
  assert.equal(await p.page.locator('#welcome:not([hidden])').count(), 0, 'no tour');
  assert.equal(await p.page.locator('.h-setup').count(), 0, 'no "Finish setting up"');
  await p.done();
  const q = await open('home=protected&tour=undo,netshield&welcomed=1');
  assert.match(await q.page.locator('.h-setup').innerText(), /NetShield is still off/);
  assert.ok(!/undo/i.test(await q.page.locator('.h-setup').innerText()), 'undo isn\u2019t owed');
  await q.done();
});
