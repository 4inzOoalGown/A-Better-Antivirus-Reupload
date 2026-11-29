// Builds the website's live demo (site/app/) from the app's real page.
//
//   npm ci && node site-demo.mjs
//
// The demo is ../frontend on the mock bridge (mock-bridge.js + the fixtures of
// internal/appapi/testdata), so it is the real app on made-up data. What
// changes for the website:
//   - the JavaScript is bundled and minified (three.js included), so the page
//     needs no import map and so no inline script for the site's CSP to allow;
//   - demo.js stands in for what Wails injects (the mock bridge), plus a few
//     lines for the website (see DEMO_EXTRA);
//   - demo.css hides what makes no sense on a web page (the window buttons).
// Run it again after changing the app's page; commit what it writes.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { FRONTEND, FIXTURES } from './server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, '..', '..', '..', 'site', 'app');
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, 'fonts'), { recursive: true });

// 1. JavaScript: app.js and everything it imports, three.js from vendor/.
const three = {
  name: 'vendored-three',
  setup(b) {
    b.onResolve({ filter: /^three(\/addons\/.*)?$/ }, a => ({
      path: a.path === 'three' ? path.join(FRONTEND, 'vendor/three/build/three.module.js') : path.join(FRONTEND, 'vendor/three', a.path.slice('three/'.length)),
    }));
  },
};
await esbuild.build({
  entryPoints: [path.join(FRONTEND, 'app.js')], outdir: OUT, bundle: true, splitting: true, format: 'esm', minify: true,
  target: 'es2022', legalComments: 'eof', chunkNames: 'chunk-[hash]', plugins: [three], logLevel: 'warning',
});

// 2. Styles: the app's stylesheet, minified, with its fonts beside it.
let css = fs.readFileSync(path.join(FRONTEND, 'style.css'), 'utf8');
const fonts = [...css.matchAll(/url\(["']?(vendor\/fonts\/[^"')]+)["']?\)/g)].map(m => m[1]);
if (!fonts.length) throw new Error('style.css: no fonts found (has the path changed?)');
for (const f of new Set(fonts)) { fs.copyFileSync(path.join(FRONTEND, f), path.join(OUT, 'fonts', path.basename(f))); css = css.split(f).join('fonts/' + path.basename(f)); }
for (const l of fs.readdirSync(path.join(FRONTEND, 'vendor/fonts'))) if (l.startsWith('LICENSE')) fs.copyFileSync(path.join(FRONTEND, 'vendor/fonts', l), path.join(OUT, 'fonts', l + '.txt'));
fs.copyFileSync(path.join(FRONTEND, 'vendor/three/LICENSE'), path.join(OUT, 'LICENSE-three.txt'));
fs.writeFileSync(path.join(OUT, 'style.css'), (await esbuild.transform(css, { loader: 'css', minify: true })).code);
fs.writeFileSync(path.join(OUT, 'demo.css'), [
  '/* The website demo: no window buttons, and nothing to drag. */',
  '#wc{display:none!important}',
  'html,body{overscroll-behavior:none}',
  '',
].join('\n'));

// 3. The bridge: the mock bridge and its fixtures, plus the demo's own lines.
const fixtures = {};
for (const f of fs.readdirSync(FIXTURES)) if (f.endsWith('.json')) fixtures[f.replace(/\.json$/, '')] = JSON.parse(fs.readFileSync(path.join(FIXTURES, f), 'utf8'));
delete fixtures['alert-hostile']; // (a test of hostile strings: not for visitors)
// The safe test in the demo happens "now", and freezes the fake stealer the way the real test does.
{
  const t = fixtures['alert-test'], now = fixtures['home-protected'].now;
  Object.assign(t, { time: now, latencyMs: 110, instant: true });
  for (const x of [...t.baits, ...t.did]) x.time = now;
}
let bridge = fs.readFileSync(path.join(HERE, 'mock-bridge.js'), 'utf8');
// The mock's bait contents carry a test string for the markup checks; visitors see a plain fake list.
const testLine = "<img src=x onerror=alert(9)> <script>alert(10)</script>\\n";
if (!bridge.includes(testLine)) throw new Error('mock-bridge.js: the bait-show test line moved; update site-demo.mjs');
bridge = bridge.replace(testLine, 'paypal     sam.wright@outlook.com      Spring-Lantern-41\\n');
const DEMO_EXTRA = `
// ---- website demo ----
// The page draws at the size the visitor actually sees (the frame is scaled down).
(() => {
  const pr = Number(new URLSearchParams(location.search).get('pr'));
  if (pr > 0 && pr <= 3) try { Object.defineProperty(window, 'devicePixelRatio', { get: () => pr, configurable: true }); } catch {}
  window.__abaErrors = window.__abaErrors || [];
  // The app moves focus to each screen's heading. In a page's frame that would pull the visitor's
  // keyboard focus out of the page, so it waits until they've clicked or typed inside the demo.
  const focus = HTMLElement.prototype.focus;
  HTMLElement.prototype.focus = function (o) { if (navigator.userActivation && !navigator.userActivation.hasBeenActive) return; return focus.call(this, o); };
})();
`;
const minBridge = (await esbuild.transform('window.__FIXTURES = ' + JSON.stringify(fixtures) + ';\n' + bridge + DEMO_EXTRA, { loader: 'js', minify: true, target: 'es2022' })).code;
fs.writeFileSync(path.join(OUT, 'demo.js'), minBridge);

// 4. The page: the app's index.html without its import map (the bundle needs none).
let html = fs.readFileSync(path.join(FRONTEND, 'index.html'), 'utf8');
const map = /<script type="importmap">[\s\S]*?<\/script>\n?/;
if (!map.test(html)) throw new Error('index.html: no import map (has the page changed?)');
html = html.replace(map, '')
  .replace('<script src="boot.js"></script>', '<script src="demo.js"></script>')
  .replace('<link rel="stylesheet" href="style.css">', '<link rel="stylesheet" href="style.css">\n<link rel="stylesheet" href="demo.css">\n<meta name="robots" content="noindex">')
  .replace('<title>ABA</title>', '<title>ABA (demo)</title>\n<link rel="icon" href="../logo.svg" type="image/svg+xml">');
if (!html.includes('demo.js') || !html.includes('demo.css')) throw new Error('index.html: the head has changed; update site-demo.mjs');
fs.writeFileSync(path.join(OUT, 'index.html'), '<!-- Built by cmd/aba-app/uitest/site-demo.mjs from cmd/aba-app/frontend. Don\'t edit: run it again. -->\n' + html);

let total = 0; const list = [];
for (const f of fs.readdirSync(OUT, { recursive: true })) { const p = path.join(OUT, f); if (fs.statSync(p).isFile()) { total += fs.statSync(p).size; list.push(f + ' ' + fs.statSync(p).size); } }
console.log(list.join('\n') + '\nsite/app: ' + (total / 1024).toFixed(0) + ' KB');
