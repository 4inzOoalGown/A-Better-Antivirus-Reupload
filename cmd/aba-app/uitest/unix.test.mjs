// The page on macOS and Linux (docs/app-unix.md): Info().os says which, and
// the words and paths follow (a Mac, a computer, /… paths), with nothing of
// Windows' left in what the app itself says. Same rules as ui.test.mjs: the
// real page, the app's CSP, the mock bridge, no console errors or requests.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';
import { start, FIXTURES } from './server.mjs';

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
  return { page, settle, done, acts };
}
const text = (page, sel) => page.evaluate(s => document.querySelector(s).innerText, sel);
const toast = (page, re) => page.waitForFunction(r => [...document.querySelectorAll('.toast')].some(t => new RegExp(r).test(t.textContent)), re.source);

for (const [os, word, home] of [['darwin', 'Mac', '/Users/you/'], ['linux', 'computer', '/home/you/']]) {
  test(`${os}: says "${word}", never "PC" or Windows`, async () => {
    const o = await open(`os=${os}&home=frozen&screen=settings`);
    assert.equal(await o.page.evaluate(() => document.body.dataset.os), os);
    const seen = [];
    for (const tab of await o.page.locator('.s-tabs button').evaluateAll(bs => bs.map(b => b.dataset.tab))) {
      await o.page.locator(`.s-tabs button[data-tab=${tab}]`).click(); await o.settle(9, 11);
      seen.push(await text(o.page, '#settings'));
    }
    await o.page.evaluate(() => window.__aba.go('home')); await o.settle(9, 12);
    seen.push(await text(o.page, '.screen.on'));
    // What the fixtures (Windows' data, from Go) say may say "PC"; nothing
    // of the page's own may.
    const said = [];
    const walk = v => typeof v === 'string' ? /\bPC\b/.test(v) && said.push(v) : v && typeof v === 'object' && Object.values(v).forEach(walk);
    for (const f of fs.readdirSync(FIXTURES)) if (f.endsWith('.json')) walk(JSON.parse(fs.readFileSync(path.join(FIXTURES, f), 'utf8')));
    let all = seen.join('\n');
    for (const s of said) all = all.split(s).join('');
    all = all.split('waits until nobody is using the PC').join(''); // the mock's own doctor (Windows')
    assert.doesNotMatch(all, /\bPC\b/, 'no "PC": ' + (all.match(/.{0,60}\bPC\b.{0,30}/) || [''])[0]);
    assert.doesNotMatch(all, /Windows’ auditing|Windows lists it/, 'no Windows wording');
    assert.match(all, new RegExp(`this ${word}`), `says this ${word}`);
    // the traps macOS and Linux don't have aren't offered
    assert.doesNotMatch(seen[1], /Clipboard bait|Miner trap/);
    await o.done();
  });

  test(`${os}: paths are /… for your own bait and a trusted program`, async () => {
    const o = await open(`os=${os}&home=protected&screen=catalog`);
    await o.page.locator('.cat-tabs button[data-cat=Custom]').click();
    const own = o.page.locator('.cc.own input');
    assert.ok((await own.getAttribute('placeholder')).startsWith(home), 'placeholder');
    for (const [bad, why] of [['C:\\Users\\sam\\x.txt', /starting with \//], ['/home/sam/*.txt', /wildcards/], ['/home/sam/../x.txt', /“\.\.”/],
      ['/etc/x.txt', /system’s/], ['/home/sam/', /file’s name/]]) {
      await own.fill(bad); await o.page.locator('.cc.own .btn').click();
      assert.match(await text(o.page, '.cc.own .fl-msg'), why, bad);
    }
    await own.fill(home + 'Desktop/bank logins.txt'); await o.page.locator('.cc.own .btn').click();
    await toast(o.page, /bank logins\.txt is a bait/);
    await o.page.evaluate(() => window.__aba.go('trusted')); await o.settle(9, 12);
    await o.page.locator('#trusted .hd-btns .btn').click();
    const path = o.page.locator('.dlg label.fl', { hasText: 'The program' }).locator('input');
    assert.ok((await path.getAttribute('placeholder')).startsWith('/'), 'program placeholder');
    assert.doesNotMatch(await text(o.page, '.dlg'), /C:\\/);
    for (const [bad, why] of [['C:\\Tools\\tool.exe', /full path/], ['/usr/bin/*', /Name the program/], ['**/ab', /Name the program/], ['/usr/bin\\x', /\\/]]) {
      await path.fill(bad); await o.page.locator('.dlg .btn.primary').click(); assert.match(await text(o.page, '.dlg .fl-msg'), why, bad);
    }
    await path.fill('/opt/backup/**/agent*'); await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /leaves it alone/);
    const a = await o.acts();
    assert.deepEqual(a[0], ['bait-add-file', '', home + 'Desktop/bank logins.txt']);
    assert.equal(JSON.parse(a[1][2]).path, '/opt/backup/**/agent*');
    await o.done();
  });

  test(`${os}: the locked view`, async () => {
    const o = await open(`os=${os}&mode=locked&home=frozen`);
    const t = await text(o.page, '#locked');
    assert.doesNotMatch(t, /\bPC\b/);
    assert.match(t, /Open ABA/);
    await o.done();
  });
}

test('windows: unchanged (PC, C:\\ paths)', async () => {
  const o = await open('home=protected&screen=catalog');
  assert.equal(await o.page.evaluate(() => document.body.dataset.os), 'windows');
  await o.page.locator('.cat-tabs button[data-cat=Custom]').click();
  assert.ok((await o.page.locator('.cc.own input').getAttribute('placeholder')).startsWith('C:\\'));
  assert.match(await text(o.page, '#catalog'), /this PC/);
  await o.done();
});
